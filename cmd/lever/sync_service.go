// The API-side wiring of total sync: the one builder that turns the composition
// root's store into the collaborator the eight /v1/sync statements are served by.
//
// WHY THIS IS A FILE OF ITS OWN. main.go is the composition root and this feature
// grew it past AGENTS.md's 600-line breakpoint — "A file you are about to grow past
// ~600 lines is split in the same commit that grows it" — so the builder this
// feature added moved out of it. login_budget.go and sweepers.go are the precedent in
// this package for splitting a composition-root file along a subject, and pairing.go
// and settings.go are the precedent for a builder in a file named for its feature.
// main.go keeps the entry point and the wiring that calls this.
//
// WHY NOT IN sync.go, WHICH IS THE TOTAL-SYNC FILE BESIDE THIS ONE. sync.go is the
// website's surface: syncReaderAdapter maps *store.PG onto web.SyncReader, and
// syncViewFor hands it to buildWeb as WebsiteConfig.Sync. That is the BROWSER side of
// the same feature, and the two meet at a seam — internal/web may import only
// internal/config and internal/oidc, so the adapter lives here and the builder
// cannot live there. This file is the other side of that seam: no internal/web, no
// row mapping, no adapter — server.Deps.Sync only. One file per seam, in the voice
// login_budget.go and sweepers.go already use for the two budgets that meet in
// buildApp.
//
// What IS NOT HERE. No route, no handler and no decrypt: the server holds ciphertext
// only (ADR 0007), so the eight statements need a *store.PG and nothing else, and this
// function is that and nothing more. Its doc says why the return type is the concrete
// *server.SyncService and why there is no secret to look for; cmd/lever/sync.go's
// header is where the browser side says the same thing about the vault key's
// derivation inputs.
package main

import (
	"github.com/archimedes-codes/lever/internal/server"
	"github.com/archimedes-codes/lever/internal/store"
)

// buildSyncService is the composition root's one line for the total-sync
// collaborator: the eight /v1/sync statements over the SAME *store.PG
// buildDevices and buildSettingsService received, or nil when there is no
// database to back them.
//
// IT NEEDS NO NEW ENV VAR AND NO NEW SECRET, and saying so is the point of
// this comment: the ABSENCE of a key is the interesting fact. Unlike the
// settings collaborator there is no second argument to check — the server
// holds CIPHERTEXT ONLY on these routes (the records are sealed client-side
// under a vault key the client derives, ADR 0007) — so there is no
// LEVER_SYNC_MASTER_KEY to decode, no config field to read and nothing for
// this function to fail on beyond the store assertion.
//
// IT RETURNS THE CONCRETE TYPE AND NOT server.SyncStore, on
// buildSettingsService's stated reason: Deps.Sync is the interface, so this
// function's value is assignable to it either way — but returning
// *server.SyncService keeps the nil a REAL nil. A nil *SyncService returned
// as an interface would be a TYPED nil: a non-nil interface holding a nil
// pointer, which would fail the handler's `deps.Sync == nil` check and panic
// on the first call instead of answering 503. NewSyncService returns an
// untyped nil for its one nil cause, so the concrete return type is what makes
// that unreachability visible at the call site.
//
// The nil branch is buildDevices' and buildSettingsService's: a store.Store
// that is not a *store.PG cannot back the eight sync statements, which live on
// *store.PG. The nil is not logged, for the same reason theirs is not:
// store.Open has already warned at Warn level that LEVER_DATABASE_URL is
// unset, and a third line would be the same fact twice.
func buildSyncService(st store.Store) *server.SyncService {
	pg, ok := st.(*store.PG)
	if !ok {
		return nil
	}
	return server.NewSyncService(pg)
}
