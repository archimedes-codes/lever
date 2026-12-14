// The composition root's one line for the notification recipient: the collaborator
// the real notification route reaches to find out WHO to mail.
//
// WHY THIS IS A FILE OF ITS OWN AND NOT A FUNCTION IN main.go. main.go is the
// composition root and it is close to AGENTS.md's 600-line breakpoint — web.go's
// header says so in as many words, and it is the reason that file was split once
// already. One builder is 37 lines, most of which is the argument, and appending the
// argument to main.go is how a file crosses a tripwire for no code. sync.go,
// settings.go, login_budget.go and sweepers.go are the in-package precedent for one
// builder per subject, and the seam taken here is the same one they took: a
// composition-root function named for the collaborator it builds.
//
// WHY NOT IN cmd/lever/sync.go OR settings.go BESIDE IT. Neither subject is
// notifications, and AGENTS.md's rule is one subject per file named for its subject.
// This file holds ONE function and no adapter, which is the honest shape of a
// collaborator that needed no translation.
//
// WHAT IS NOT HERE, AND WHY IT IS THE INTERESTING PART. No adapter, no address, no
// log line and no new LEVER_ variable. The first three are argued in
// buildNotifierAddress below; the fourth is a card-wide constraint rather than a local
// one, and its cost is the ~7 mandatory edits across 5 files a new key would take. The
// send deadline and the retry budget are constants beside their use in internal/notify,
// on maxSettingsBytes' stated ground, and this builder has no number of its own to
// configure.
package main

import (
	"github.com/archimedes-codes/lever/internal/server"
	"github.com/archimedes-codes/lever/internal/store"
)

// buildNotifierAddress returns the collaborator the real notification route reaches
// to resolve its recipient, or nil when there is no database to resolve one from.
//
// IT IS THE *store.PG STRAIGHT THROUGH, AND THERE IS NO ADAPTER — which is the one
// wiring fact about this method worth stating, because every OTHER collaborator on
// Deps either has an adapter (userStoreAdapter, minterAdapter, syncReaderAdapter,
// settingsAdapter) or is a concrete service (Pairing, Devices), and a reader looking
// for the translation will not find one here.
//
// WHY NO ADAPTER: internal/server may import internal/store, so a NotifyService type
// over *store.PG would be the second type that buys nothing — the exact argument
// settings_service.go and sync_service.go make for naming *store.PG directly inside
// their own services, applied one layer up. server.Deps.NotifierAddress IS an
// interface, and that is a DIFFERENT question with a different answer: the interface
// exists so a unit test can drive the arms a poolless *store.PG cannot reach (a
// recipient miss, a driver failure behind the lookup), following SettingsStore and
// SyncStore. A test double substitutes for the FIELD; nothing needs to sit between
// this function and the store to make that possible.
//
// The nil branch is buildDevices', buildSettingsService' and buildSyncService's:
// store.Open returns the store.Store INTERFACE, so this is a type assertion, and its
// failure IS the "no database" case — store.Open returns store.Disabled exactly when
// LEVER_DATABASE_URL is unset. The nil is not logged, for their stated reason:
// store.Open has already warned at Warn level, and a fourth line would be the same
// fact four times.
//
// THE ADDRESS NEVER PASSES THROUGH HERE. It is read by store.PG.NotifyAddress and
// handed straight to a notifier by a handler in internal/server; this function holds
// no address, logs none and has no reason to see one.
//
// THE NIL IS PINNED, AND THE PIN RUNS IN THE PLAIN TEST RUN.
// cmd/lever/notifications_test.go asserts buildNotifierAddress(store.NewDisabled())
// is nil, which is the reachable half of the property this doc argues for:
// store.Open returns *store.Disabled and never *store.PG when LEVER_DATABASE_URL is
// unset, so the assertion below fails and the collaborator is the real nil that makes
// POST /v1/notifications answer 503. The unreachable half — a *store.PG with a nil
// pool — is NOT constructed in a test, because this package has no reason to be able
// to build one; that is the same claim as "cannot arise", stated as a test rather
// than as a comment.
func buildNotifierAddress(st store.Store) server.NotifierAddress {
	pg, ok := st.(*store.PG)
	if !ok {
		return nil
	}
	return pg
}
