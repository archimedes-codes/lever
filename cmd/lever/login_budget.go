// The login budget: the SECOND attempt budget, the middleware that renders its
// decision, and the sweeper that owns every background goroutine cmd/lever starts.
//
// SPLIT OUT OF web.go, and the seam is AGENTS.md's file-size rule read as a design
// instruction rather than a tidiness measure: web.go crossed 700 lines the moment
// the budget and the three sweepers landed, and a file that long is read whole or
// not at all. The subjects are genuinely different — web.go is the website's
// wiring, this file is a rate limit and the goroutines that keep three caches from
// growing forever — and they meet at exactly one point: buildApp builds the budget
// and run joins its sweeper.
//
// WHAT THIS FILE OWNS, AND WHERE THE MOUNT IS. The budget is built from
// configuration, rendered as a 429 with an audit record that carries no
// credential, fails open on a limiter error, and is swept and JOINED by
// runBackgroundSweepers alongside the claim budget's and the session sweeper's.
//
// THE MOUNT IS IN internal/web, THROUGH A SEAM, AND THAT IS DELIBERATE. The
// /auth/login leaf is registered by internal/web's route table, chi's r.With(...)
// has to be written at the registration, and internal/web may not import
// internal/ratelimit — its imports are internal/config and internal/oidc only. So
// WebsiteConfig carries a LoginBudget field of type func(http.Handler) http.Handler,
// which names no type from either side, NewRouter applies it to the leaf and to no
// other route, and buildWeb in web.go fills it with this file's middleware. The
// policy stays here; the routing stays in the package that owns the route table.
package main

import (
	"log/slog"
	"net/http"
	"strconv"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/ratelimit"
	"github.com/archimedes-codes/lever/internal/server"
)

// --- the login budget --------------------------------------------------------

// buildLoginLimiter builds the login budget from configuration, or nil when there
// is none — the same "nil is a configuration answer" shape buildLimiter uses, and
// for the same reason.
//
// IT IS A SECOND ratelimit.New INSTANCE, NOT THE CLAIM BUDGET'S. Sharing one would
// mean a human who flooded /auth/login spent their own claim budget, which is
// self-inflicted denial of service: the two routes bound different resources
// (an outbound provider fetch and flow state, versus a claim transaction) and a
// client that exhausts one must not be refused the other.
//
// GET /auth/login is the route that allocates flow state and can trigger an
// outbound provider fetch, so it is the route that gets an address-keyed budget.
// The CALLBACK gets none: every surveyed source puts the limit on initiation, and
// refusing a human the completion of a flow they already started would be worse
// than the flood it prevents.
//
// Its key is the client address internal/server's resolver put on the request
// context — the TCP peer, unless LEVER_TRUSTED_PROXIES names a proxy whose
// X-Forwarded-For lever believes — masked to its /64 when that address is IPv6 by
// server.CanonicaliseClientAddress, so with no allowlist configured the default,
// the budget cannot be evaded by sending a header and cannot be evaded by a host
// minting a fresh SLAAC address per request either.
func buildLoginLimiter(cfg *config.Config, logger *slog.Logger) ratelimit.Limiter {
	budget := config.AttemptBudget{Burst: cfg.LoginBurst, Interval: cfg.LoginInterval}
	if budget.Burst == 0 || budget.Interval == 0 {
		logger.Info("login budget: disabled (LEVER_LOGIN_BURST or LEVER_LOGIN_INTERVAL is zero)")
		return nil
	}
	logger.Info("login budget: enabled", "burst", budget.Burst, "interval", budget.Interval.String())
	return ratelimit.New(budget)
}

// loginBudgetMiddleware bounds GET /auth/login's initiation rate for one client
// address, and is the middleware the composition root mounts on that leaf and
// nowhere else.
//
// It is internal/server's claimBudget written against the website's own route,
// and the four things it shares with that middleware are deliberate rather than
// copied by habit:
//
//   - ONE Allow call per request, never a Sweep. Eviction is the sweeper's job
//     and cmd/lever owns that goroutine; sweeping here would put an O(live
//     addresses) pass on the front door's hot path.
//   - FAIL OPEN on a limiter error, at Error level. A limiter that cannot decide
//     must not deny a legitimate human the login they are mid-flow through, and
//     nothing client-driven caused the failure.
//   - The audit record BEFORE the response, in the claim route's shape: fixed
//     vocabulary, Warn, and no state, no nonce, no session id and no code. Those
//     are live credentials and AGENTS.md says they are never logged.
//   - Retry-After only when the budget says to wait, capped as internal/server
//     caps it.
//
// A nil limiter is the "no budget" answer and returns next untouched, so a
// deployment with no login budget pays nothing on this route.
func loginBudgetMiddleware(limiter ratelimit.Limiter, logger *slog.Logger) func(http.Handler) http.Handler {
	if limiter == nil {
		return func(next http.Handler) http.Handler { return next }
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The leaf test is the route scoping, written here because the mount
			// site is internal/web's rather than this package's: the budget bounds
			// INITIATION, and the initiation route is exactly /auth/login. A
			// per-provider start (/auth/login/{label}) and the callback carry none
			// of it, and neither does any other path — so a future mount of this
			// middleware on the whole website cannot turn it into a site-wide
			// limit by accident.
			if !isLoginInitiation(r) {
				next.ServeHTTP(w, r)
				return
			}

			// Two values live in these few lines, and telling them apart is the
			// whole of the code below: the RESOLVED address, which is a fact
			// about the connection and goes in the audit record, and the KEY,
			// which is a bucket decision and goes to the limiter. They are the
			// same string only by accident of address family.
			resolved := server.ClientIPFrom(r.Context())
			if resolved == "" {
				// The empty string means the resolver never ran, which happens
				// only to a handler called directly rather than through the
				// router — and an empty KEY would put every such request in ONE
				// bucket, so it is not budgeted as if it were an address:
				// r.RemoteAddr stands in for it, and it is a real address in
				// every request that arrived through a router.
				//
				// The fallback stays exactly where it was and stays BEFORE the
				// canonicalisation below. CanonicaliseClientAddress("") is ""
				// too, so the order changes nothing today, but keeping the
				// absent-address case ahead of the key arithmetic means no
				// reader has to derive that an empty address is never turned
				// into one.
				resolved = r.RemoteAddr
			}

			// The KEY, derived from the resolved address and never logged: an
			// IPv6 address masked to its /64, everything else untouched —
			// server.CanonicaliseClientAddress. Without it a host with SLAAC
			// privacy addresses wins a fresh login budget per request, because
			// it presents a new address inside its /64 every time. An IPv4
			// address comes back byte for byte, port included, so the key an
			// IPv4 client spends from is exactly what it was before.
			//
			// The mask is a bound and NOTHING else. It is not what this record
			// reports, and the next line does not overwrite resolved with it.
			key := server.CanonicaliseClientAddress(resolved)

			decision, err := limiter.Allow(r.Context(), key, time.Now())
			if err != nil {
				logger.Error("login: attempt budget unavailable", "error", err)
				next.ServeHTTP(w, r)
				return
			}
			if decision.Allowed {
				next.ServeHTTP(w, r)
				return
			}

			// The record BEFORE the response, and it carries the RESOLVED
			// address rather than the key the Allow call above used.
			//
			// The two differ, and they differ in a way this file used to get
			// wrong by logging the key. The resolved address is the TCP peer
			// unless a configured proxy says otherwise, port included for IPv4
			// (clientip.go's doc comment: stripping the port would collapse
			// every client behind one NAT onto a single value); the key is that
			// address masked to its /64 when it is IPv6, and for an IPv4 client
			// it is the same string only because CanonicaliseClientAddress
			// returns IPv4 byte for byte.
			//
			// So the key would have undid the port policy for exactly the IPv4
			// clients that never configure a proxy — the log line saying
			// "192.0.2.1" where every other record in the tree says
			// "192.0.2.1:1234" — and would have reported a bucket decision as
			// though it were a fact about the connection. internal/server's
			// clientkey.go states that as a rule about its own return value
			// ("WHAT IT MUST NOT BE USED FOR: the request log's 'remote' field
			// and the claim-rejected audit record's 'remote' field … Do not
			// 'unify' them"), and this is the login route's half of that rule:
			// one variable per role, and the audit record reads the fact.
			//
			// It is also what makes the field joinable. The first time someone
			// correlates a login 429 with a request-log line or with a
			// claim-rejected record for the same client, both of those carry
			// ClientIPFrom's answer verbatim, and so does this one.
			logger.Warn(loginRejectedMsg,
				"reason", loginRejectedOverBudget,
				"status", http.StatusTooManyRequests,
				"route", loginRoute,
				"remote", resolved,
				"request_id", server.RequestIDFrom(r.Context()),
			)

			// The header first, the response second. The rendering is local rather
			// than server.RespondRetryAfter's, because that helper is unexported and
			// internal/server is not this change's to export — so the cap, the
			// round-up and the "omit rather than clamp" rule are written out here and
			// maxLoginRetryAfter states the cap this route promises. A promise longer
			// than the cap is OMITTED, never clamped: clamping would tell a client to
			// come back at a time the budget did not choose.
			writeRetryAfter(w, decision.RetryAfter)
			w.WriteHeader(http.StatusTooManyRequests)
		})
	}
}

// The login budget's audit vocabulary. Fixed constants rather than string literals
// at every call site, for the reason internal/server's claim vocabulary is: the
// log line, the wire and a test reading either cannot drift apart.
const (
	// loginRoute is the route field of every login refusal. A constant, and
	// deliberately NOT a chi.RouteContext lookup: this middleware mounts on this
	// route and no other, so the mount site is pinned at compile time.
	loginRoute = "GET /auth/login"
	// loginRejectedMsg is the ONE message every login-budget refusal produces.
	loginRejectedMsg = "login rejected"
	// loginRejectedOverBudget is the 429: the address has spent its login budget.
	loginRejectedOverBudget = "over_budget"
)

// maxLoginRetryAfter caps the Retry-After the login budget is willing to promise,
// and anything longer is OMITTED rather than clamped to it.
//
// It mirrors internal/server's maxRetryAfter for the same reason: ratelimit's
// fixed mapping cannot produce an unbounded wait for a single reservation, but a
// cap three characters wide costs nothing and a caller that renders a Decision
// somewhere else may not look the same.
const maxLoginRetryAfter = 600 * time.Second

// writeRetryAfter sets Retry-After, and sets nothing else. It is local to
// cmd/lever rather than imported from internal/server because that package's own
// copy is unexported and editing it is not this change's to do; the two agree on
// the cap, the round-up and the omit-rather-than-clamp rule.
func writeRetryAfter(w http.ResponseWriter, retryAfter time.Duration) {
	if retryAfter <= 0 || retryAfter > maxLoginRetryAfter {
		return
	}
	seconds := int64(retryAfter / time.Second)
	if retryAfter%time.Second != 0 {
		seconds++
	}
	w.Header().Set("Retry-After", strconv.FormatInt(seconds, 10))
}

// isLoginInitiation reports whether the request is the login leaf itself: the
// route that allocates flow state and can trigger an outbound provider fetch, and
// therefore the only one the login budget bounds.
//
// It is a path comparison rather than a chi route lookup because the middleware's
// mount site is internal/web's, and a route pattern lookup there would couple this
// package to chi's routing internals for one boolean. The path is a constant
// internal/web already declares, so the two agree by construction rather than by
// review.
func isLoginInitiation(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	return r.URL.Path == loginInitiationPath
}

// loginInitiationPath is the route the login budget bounds. It is internal/web's
// loginPath, spelled here because internal/web does not export it and this package
// may not edit that file.
const loginInitiationPath = "/auth/login"
