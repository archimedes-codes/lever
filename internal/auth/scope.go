// Package auth — the device-token scope vocabulary and the middleware's scope responses.
//
// The device-token scope vocabulary, and the response helpers the middleware
// answers a scope decision with.
//
// It is a separate file from pairing.go because pairing.go already carries the
// minting primitives, the sentinel taxonomy, Device, PairingStore,
// PairingService and RequireDeviceToken, and AGENTS.md puts a file's breakpoint
// at 600 lines: a file about to grow past it is split in the commit that grows
// it. Scope is one subject with its own tests (scope_test.go), so it gets its
// own file rather than more lines in a file already over the line.
//
// Nothing here imports chi or any lever package. That property is what makes
// the middleware testable with no database, and it is the reason ScopeResolver
// is a callback: auth cannot resolve a route pattern, because only chi can.
package auth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
)

// ScopeDevice is the default scope every device carries, granted at claim time.
//
// It is the DEFAULT rather than the only value because the mint path takes a scope:
// MintPairingCode's last parameter is one, "" means "the default", and the mint
// substitutes ScopeDevice for "" before the value reaches the store, so a device is
// never born scope-less. ScopeSync is the member that shipped alongside it.
//
// A device holds ONE scope string and not a set, so widening what a route accepts is
// not the same as giving a device two scopes — see ScopeSync's own doc for the
// consequence, and docs/decisions/0014-pairing-code-scope-and-the-sync-routes-widened.md
// for the decision.
//
// It is a plain string and not a typed constant so it composes with whatever a
// route declares through ScopeSet.Covers.
const ScopeDevice = "lever:device"

// ScopeSync is the SECOND member of the device-token scope vocabulary, and the one
// total sync mints.
//
// It is issuable because the mint path can now express one: pairing_codes carries a
// scope column (0011_pairing_code_scope.sql), the claim copies the code's own value
// onto the device row it creates, and a route that wants it names it in
// internal/server's routeScopes.
//
// ⚠️ A DEVICE HOLDING ScopeSync ALSO NEEDS ScopeDevice for any non-sync route.
// Device.Scope is ONE string (pairing.go's Device struct) and nothing in the tree
// ever splits it, while ScopeSet.Covers below is exact set membership — so a device
// minted with lever:sync ALONE passes the three /v1/sync* requirements and is 403'd
// on every other protected route. A route that accepts it therefore lists
// {ScopeDevice, ScopeSync}, never {ScopeSync} alone, and making the cumulative
// state real needs a list-valued devices.scope plus a splitting Covers, which is a
// separate decision ADR 0014 names under "What this decision does NOT close".
//
// It is a plain string for the same reason ScopeDevice is: it composes with whatever
// a route declares through ScopeSet.Covers.
const ScopeSync = "lever:sync"

// ErrInvalidScope is the sentinel a caller branches on when a minted scope is
// refused. Every rejection wraps it with %w, per AGENTS.md's rule that a sentinel
// is how a caller branches — so the check is errors.Is rather than a message
// comparison.
//
// IT LIVES HERE RATHER THAN BESIDE THE PACKAGE'S OTHER SENTINELS IN pairing.go,
// because this file's own header already states the reason scope has a file of
// its own: "Scope is one subject with its own tests (scope_test.go), so it gets
// its own file rather than more lines in a file already over the line." A scope
// sentinel is that subject. user.go owns the USERS seam and would be the wrong
// home for it.
//
// WHAT IT COVERS IS "NOT ONE NON-BLANK TOKEN" — blank, whitespace-bearing, or
// carrying control characters. It does NOT cover an unknown member of the
// vocabulary: there is no allowlist to be invalid against, on the reasoning
// normaliseScope gives. The error message never echoes the rejected value.
var ErrInvalidScope = errors.New("auth: invalid scope")

// ScopeSet is the set of scopes a route accepts. It is a slice rather than a
// map because the only operations on it are membership and rendering, and an
// ordered list keeps String() deterministic for a header a test can pin.
type ScopeSet []string

// Covers reports whether scope is one of the scopes in s.
//
// The comparison is exact, case-sensitive string equality, which is what
// RFC 6749 §3.3 defines a scope to be: "a list of space-delimited,
// case-sensitive strings". There is no prefix matching, no wildcard and no
// trimming, and adding any of the three would silently widen what a token may
// do — a prefix match would make "lever:device" cover "lever:device:admin".
//
// An empty s covers nothing, including the empty string.
func (s ScopeSet) Covers(scope string) bool {
	for _, candidate := range s {
		if candidate == scope {
			return true
		}
	}
	return false
}

// String renders the set as a space-delimited list, the shape RFC 6750 §3.1's
// scope attribute wants. An empty set renders "", not a placeholder.
func (s ScopeSet) String() string { return strings.Join(s, " ") }

// ScopeResolver says which scopes a route accepts. It is supplied by the
// caller — internal/server — and returns false when the route has declared no
// requirement, which the middleware must treat as a FAILURE and never as full
// access: an undeclared protected route answers 503, not 200.
//
// # Why it takes the request and not a pattern string
//
// Resolving a pattern is chi's job. auth imports no chi and no lever package —
// `go list -deps ./internal/auth` has no entry outside the module — and that
// property is what makes the middleware testable with no database. Handing the
// callback the request keeps that intact: internal/server, which owns chi,
// closes over a resolver that does the resolving, and auth only ever sees
// strings. Do not add a pattern-string parameter to force auth to resolve one.
//
// # Three measured chi findings, re-verified on the v5.5.0 pin
//
// These are why the resolver lives on the server side, and they were measured
// on a router shaped like lever's — a GROUP-level r.Use, which is how
// routeNotifications, routeDevices and routeSettings mount this middleware. A
// router-level Use behaves differently and does not prove any of this. Symbols
// are cited by name, not by line: chi is a third-party module and its pin has
// already moved once.
//
//  1. In a group-level middleware, chi.RouteContext(ctx).RoutePattern() is NOT
//     empty before next.ServeHTTP. It returns the MOUNT PREFIX —
//     "/v1/devices/*" for GET /v1/devices/current — and only becomes the leaf,
//     "/v1/devices/current", after next. Reading it early therefore matches a
//     prefix, and ARCHITECTURE.md already records the hazard for mount stubs:
//     a prefix "would silently start matching a new sub-route".
//  2. Mux.Find MUTATES the context it is given. Routes.Find appends to
//     rctx.RoutePatterns, and Context.RoutePattern joins RoutePatterns with ""
//     and trims — the join is the load-bearing half. Calling Find on the
//     REQUEST's context inside this middleware turned the request logger's
//     route field from "/v1/devices/current" into
//     "/v1/devices/v1/devices/current", and the request 404s. That is silent
//     corruption of every protected request's log line.
//  3. The fix is chi's own and documented on Mux.Find: "manage the state
//     carefully or make a NewRouteContext()". A scratch context —
//     chi.NewRouteContext() with Routes copied across — returns the correct
//     leaf for every protected route and leaves the request's RoutePatterns
//     untouched.
//
// So: do not reach for RoutePattern() inside auth, and never call Find on a
// context that belongs to the request.
type ScopeResolver func(r *http.Request) (ScopeSet, bool)

// VerifyDeviceTokenWithScope resolves a bearer token to the device that holds it,
// including its scope. The scope is read by the scoped lookup beside it rather
// than by widening DeviceByTokenHash: that method's two-string return is what
// keeps internal/store from importing internal/auth, and its shape — and that of
// the scoped method this one calls — is pinned by
// TestPairingStoreMethodShapesArePinned's reflect assertion on *store.PG. There
// is exactly ONE query on this path: store's DeviceScopeByTokenHash selects id,
// name, scope and the device's OWNER id in a single statement, and
// DeviceByTokenHash is not called here at all.
//
// The scope arrives as the third string of PairingStore.DeviceScopeByTokenHash
// rather than as a Device, for the same reason: neither side of the boundary
// names a type from the other. The service assembles the Device, exactly as
// VerifyDeviceToken does. So does the OWNER, the fourth string of that same
// statement — devices.user_id of the authenticating device's own row, which is
// why this method needs no second query to know whose device it is.
//
// The error contract is VerifyDeviceToken's and is not re-derived here: a device
// the store will not return — unknown or revoked — is ErrInvalidToken, which the
// middleware reports as a 401; any other error means the check could not be
// performed and is reported as a service failure, never as an invalid token.
func (s *PairingService) VerifyDeviceTokenWithScope(ctx context.Context, token string) (Device, error) {
	if s.store == nil {
		return Device{}, fmt.Errorf("auth: verify device token: %w", ErrStoreUnavailable)
	}

	tokenHash := HashToken(token)
	id, name, scope, userID, err := s.store.DeviceScopeByTokenHash(ctx, tokenHash)
	if err != nil {
		// The store reports a refusal to authenticate — unknown or revoked —
		// as ErrInvalidToken, and that is a 401. Any OTHER error means the
		// check could not be performed at all (a database that is down, say)
		// and must be reported as a service failure, never as an invalid
		// token: collapsing the two would answer 401 for a credential that is
		// perfectly fine. The design reserves "any other DB error" for 500.
		if errors.Is(err, ErrInvalidToken) {
			return Device{}, fmt.Errorf("auth: no device for token: %w", ErrInvalidToken)
		}
		return Device{}, fmt.Errorf("auth: verify device token: %w", err)
	}
	if !TokenMatches(tokenHash, token) {
		// DEAD ON EVERY INPUT, stated plainly so the next reader does not
		// mistake this for a check that can fail. tokenHash is HashToken(token)
		// computed a few lines above and token is never reassigned, so this
		// re-hashes the same value and compares it to itself: TokenMatches
		// returns HashToken(token) == tokenHash, which is true by construction.
		// There is no input that takes the branch, which is also why no test can
		// distinguish a correct implementation from a broken one here — the
		// branch is untestable, not merely untested.
		//
		// It is kept anyway, as the repo's settled contract on this method and a
		// deliberate defence-in-depth idiom: the invariant it would catch is
		// "never look up a token by anything other than its own hash", and if a
		// future edit ever DID reassign token between the hash and this line,
		// the idiom would start carrying its weight. That is the whole of its
		// value. It is not load-bearing today, it is not a second verification
		// of the store's result, and no test may be cited as evidence that it
		// works.
		return Device{}, fmt.Errorf("auth: no device for token: %w", ErrInvalidToken)
	}

	// The scope is logged beside the id because it is identity-adjacent, not a
	// credential: it says what a device may do, never whether it is allowed to
	// be. The token itself is never here. The owner id is the same class —
	// identity, not a credential — so it goes in beside them, and it is the ONE
	// field of the four a handler can scope a request by.
	s.logger.Debug("verified device token", "device_id", id, "scope", scope, "user_id", userID)
	return Device{ID: id, Name: name, Scope: scope, UserID: userID}, nil
}

// insufficientScope answers a request whose credential is valid but whose scope
// does not cover what the route names. It is the first 403 in this module: the
// other failure is 401, "we do not know who you are", and these are different
// facts.
//
// RFC 6750 §3.1 defines insufficient_scope for 403, and its scope attribute
// carries THE SERVER'S REQUIREMENT — what the route needed — not the token's
// holdings. That distinction is the one everyone gets backwards, and getting it
// backwards tells the client to go and acquire the scope it already has.
//
// required is rendered through ScopeSet.String, so it is a space-delimited list
// inside a quoted-string; the sets in use are fixed names with no quotes or
// spaces of their own.
//
// # The scope attribute is conditional; the DECISION is not
//
// error="insufficient_scope" is always emitted, but scope= is omitted when
// required renders empty — which now happens, because RequireDeviceToken answers
// 403 for a resolver that declares an empty requirement instead of waving it
// through. RFC 6750 §3.1's scope attribute is a token-scope value, a list of one
// or more scope-name tokens, so scope="" is not a legal rendering of "no
// requirement": an empty value parses as one empty scope name. Omitting the
// attribute is the honest spelling, and it costs nothing because the client is
// not going to acquire a scope anyway — the route declared none it could satisfy.
//
// This guard is cosmetic and local to the header. Nothing about it weakens the
// 403: the status and the body are identical whether the requirement is empty or
// not, and TestInsufficientScopeOmitsTheAttributeWhenTheRequirementIsEmpty in
// scope_test.go pins all three (403, body, attribute) in both directions. Do not
// let "the header omits it when empty" be read as "an empty requirement is
// allowed through" — that is the bug this whole path exists to close.
func insufficientScope(w http.ResponseWriter, required ScopeSet) {
	header := `Bearer, error="insufficient_scope"`
	// Only a non-empty requirement renders a scope attribute; see above.
	if rendered := required.String(); rendered != "" {
		header += `, scope="` + rendered + `"`
	}
	w.Header().Set("WWW-Authenticate", header)
	writeAuthError(w, http.StatusForbidden, "insufficient scope")
}

// unauthorized answers a failed authentication. The scheme is advertised
// without a realm string, and never with a token in it.
//
// The bare Bearer carries no attributes, and that is correct for "no credential
// presented": RFC 6750 §3.1 says the no-credential case must carry no error
// code. Do not add error= or scope= here — TestUnauthorizedHeaderIsUnchangedByScope
// in scope_test.go pins it, so the 403 work cannot leak into the 401 path.
func unauthorized(w http.ResponseWriter, message string) {
	w.Header().Set("WWW-Authenticate", `Bearer`)
	writeAuthError(w, http.StatusUnauthorized, message)
}

// writeAuthError answers an auth failure with a small JSON body. It is local on
// purpose: auth is a feature package and must not import server, so it cannot
// reuse the server response helper. The message argument is a fixed string from
// this package, never user input, so the literal concatenation cannot inject —
// and a 503 body must stay a fixed string, because anything derived from the
// request would leak server internals into a response.
func writeAuthError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	// json.Marshal keeps the escaping correct even though today's messages are
	// fixed strings defined in this package.
	body, err := json.Marshal(map[string]string{"error": message})
	if err != nil {
		body = []byte(`{"error":"internal error"}`)
	}
	_, _ = w.Write(body)
}
