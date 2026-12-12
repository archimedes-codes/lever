package main

// The compile-time pin that *store.PG really satisfies internal/web's
// SessionStore, and the reason it lives HERE rather than in either package.
//
// WHY THE SEAM WAS BROKEN, AND WHY NOTHING CAUGHT IT. Three sibling tasks were
// merged: one declared SessionStore in internal/web with five methods, another
// implemented only the four its own task text named. internal/web's tests passed
// on a fake store and internal/store's on *PG directly, so `go test ./...` was
// green over a seam that did not hold — every method SignIn depends on existed
// except the one that retires a human's prior sessions.
//
// WHAT THE MISSING METHOD WOULD HAVE COST. SessionService.SignIn calls
// DeleteSessionsForUser before it inserts the freshly minted id. Without it the
// pre-sign-in row survives, and an id known before sign-in — including one a
// session-fixation attacker planted — still authenticates afterwards. That is
// precisely the acceptance criterion the regeneration rule exists to satisfy, so
// the gap was not cosmetic.
//
// WHY THE PIN IS HERE, AND NOT IN internal/store OR internal/web. ARCHITECTURE.md
// draws the graph one way ("One way, no cycles") with cmd/lever at the top
// reaching both store and server, and it states the rule this file would break
// out loud: "cmd/lever is the only package reaching both store (to open it, and
// for -migrate) and server (to serve)". The store's own files add the harder
// version — store_pairing.go says a seam import "would invert the dependency
// rule", and store_sessions_test.go records that the structural claim "is proved
// from the web side, not from here". Symmetrically, internal/web is declared to
// import neither store nor auth, so it may not name store.PG either.
//
// That leaves the composition root, which is already the package that names both
// sides for exactly this kind of translation: cmd/lever/pairing.go adapts store
// types to auth interfaces and ends with the same shape of assertion,
// `var _ auth.TokenVerifier = tokenVerifier{}`. This file is that pattern
// pointed at the human-session seam.
//
// WHY THE ASSERTION IS ON *store.PG AND NOT ON AN ADAPTER. pairing.go needs an
// adapter because the store reports a device miss as pgx.ErrNoRows, a value auth
// cannot name. The session seam needs nothing translated — SessionStore's
// methods name only string, time.Time and error, which is the design internal/web
// documented on purpose ("the persistence layer must satisfy this interface
// without importing web, so nothing here names a type from either side") — so an
// adapter here would be a second thing to keep in step for no benefit. When a
// later card wires the session service into this package, *store.PG is what it
// will pass to web.NewSessionService, and this line is what makes that wiring a
// compile error rather than a runtime one.
//
// THE WIRING HAS LANDED, AND THIS PIN IS NOW LOAD-BEARING. web.go's
// buildSessions builds web.SessionService over *store.PG and buildWeb hands the
// service to NewRouter, so this file no longer stands alone: the line below is
// what keeps the real call compiling. What follows is kept as the record of why
// the pin was worth a file of its own BEFORE the wiring existed.
//
// WHAT IS NOT HERE YET (predates the wiring above; historical): no card has wired
// internal/web into cmd/lever yet, so this pin is currently the only thing in
// the tree that names both sides of the seam at once. That is a feature of the
// location rather than a defect — the moment the wiring card lands, the same
// line guards the real call — but it does mean the pin stands alone until then.
//
// WHAT THIS PINS AND WHAT IT DOES NOT. It pins STRUCTURAL SATISFACTION: rename a
// method, change a signature, or drop one from the store and the build fails
// here, at the composition root, instead of silently at a seam. It says nothing
// about behaviour — TestDeleteSessionsForUserRetiresExactlyOneUsersSessions in
// internal/store owns that, against a real database.
//
// The typed nil is never called and never dereferenced: it exists so the
// compiler has a *PG to check against. Nothing in this file runs at runtime, and
// adding anything that does would make it a second wiring site rather than a pin.

import (
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/web"
)

// The seam, pinned. If this line ever fails to compile, the fix is in
// internal/store — add the method internal/web's interface asks for — and NOT
// here, and NOT by trimming the interface to fit whatever the store happens to
// have. The fifth method is load-bearing: SignIn's regeneration is a delete.
var _ web.SessionStore = (*store.PG)(nil)
