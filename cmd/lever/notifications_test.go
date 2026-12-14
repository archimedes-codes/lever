// The composition root's pin on the notification recipient collaborator: the one
// property of buildNotifierAddress that a plain `go test` can reach.
//
// WHY THIS IS A FILE OF ITS OWN AND NOT A TEST IN notifications.go's neighbourhood.
// cmd/lever's other notification test is notifications_e2e_test.go, and it carries
// `//go:build integration` because it drives buildApp over a real Postgres — which
// means the property below has never run on a box without a database, and the
// builder it covers had no coverage at all in the plain run. This file has no build
// tag and no database, on the pattern cmd/lever's pairing_test.go, main_test.go and
// sync_boot_test.go already set.
//
// WHAT IS PINNED, AND WHAT IS NOT. Deps.NotifierAddress's own doc claims the typed-nil
// hazard cannot arise, because buildNotifierAddress type-asserts a *store.PG out of a
// store.Store and returns nil when the assertion fails. The REACHABLE half of that is
// testable from here: store.Open returns *store.Disabled, never *store.PG, when
// LEVER_DATABASE_URL is unset, so buildNotifierAddress(store.NewDisabled()) must be
// nil. The UNREACHABLE half — a *store.PG with a nil pool — is not constructed here
// on purpose: this package has no reason to be able to build one, and a test that
// could would be testing a state the composition root cannot produce.
package main

import (
	"testing"

	"github.com/archimedes-codes/lever/internal/store"
)

// TestBuildNotifierAddressIsNilWithoutADatabase is the pin.
//
// The store a no-database deployment runs on is store.Disabled — store.Open returns
// it whenever LEVER_DATABASE_URL is unset — and it is not a *store.PG, so the type
// assertion in buildNotifierAddress fails and the collaborator is nil. That nil is
// what makes POST /v1/notifications answer 503 while POST /v1/notifications/test
// still works: the probe takes its address from the request and needs no owner.
//
// IT IS ALSO the reason the typed-nil hazard cannot arise. A collaborator that came
// back non-nil from a store with no pool would put a nil *pgxpool.Pool inside an
// interface, and the route's first statement — the nil check on Deps.NotifierAddress —
// would pass it straight through to a method that answers ErrDisabled. The nil here is
// the real nil, and asserting it is what keeps it that way.
func TestBuildNotifierAddressIsNilWithoutADatabase(t *testing.T) {
	disabled := store.NewDisabled()

	if disabled.Connected() {
		t.Fatal("store.NewDisabled().Connected() = true: this test is not exercising the " +
			"no-database store, so its nil assertion would prove nothing")
	}

	if got := buildNotifierAddress(disabled); got != nil {
		t.Errorf("buildNotifierAddress(store.NewDisabled()) = %v, want nil: store.Open "+
			"returns *store.Disabled and never *store.PG when LEVER_DATABASE_URL is unset, so "+
			"the type assertion must fail and the collaborator must be the real nil that makes "+
			"POST /v1/notifications answer 503 rather than reach a poolless *store.PG", got)
	}

	// THE SAME NIL COMES OUT OF THE COMPOSITION ROOT'S OWN PATH, which is the half
	// this package cannot argue about from a bare store: buildApp is the only caller
	// of buildNotifierAddress, it opens the store with store.Open, and store.Open
	// returns store.Disabled for a config with no DatabaseURL. The config is built
	// here as a literal rather than through config.Load, so the test reads the same
	// environment-independent way every other cmd/lever unit test does.
	cfg := testConfig()
	cfg.DatabaseURL = ""
	if cfg.DatabaseConfigured() {
		t.Fatal("a config with an empty DatabaseURL still reports DatabaseConfigured(): " +
			"buildApp would take the pool branch and this pin would be asserting about a " +
			"different deployment than the one it names")
	}

	app, err := buildApp(t.Context(), cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildApp() with no database returned an error: %v", err)
	}
	defer app.store.Close()

	if app.store.Connected() {
		t.Fatal("buildApp() came up with a connected store and no LEVER_DATABASE_URL: the " +
			"pin below would be about a deployment that has a database")
	}
	if got := app.deps.NotifierAddress; got != nil {
		t.Errorf("Deps.NotifierAddress = %v after buildApp() with no database, want nil: "+
			"the collaborator the route checks for is only ever a real nil, and a non-nil one "+
			"here would put a poolless *store.PG inside an interface the route trusts", got)
	}
}
