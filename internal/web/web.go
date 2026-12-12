// Package web is lever's website: the HTML views, the human session that
// authenticates them, and the routes a signed-in human reaches.
//
// It is a package of its own rather than part of internal/server because
// that package's contract is one Content-Type for every route — "the 404 and
// the 405 included" (internal/server/respond.go) — and a browser-facing
// front door answers text/html. See ADR 0003.
package web
