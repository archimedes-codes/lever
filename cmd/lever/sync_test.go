// The total-sync browser surface's composition-root tests: the one property a
// handler's 503 branch depends on and that no compiler check provides, plus the
// mapping the adapter does when it CAN reach a store.
//
// WHY THE NIL PAIR IS TESTS AND A COMMENT. syncViewFor's nil branch exists to
// keep a nil *store.PG from becoming a TYPED nil — a non-nil web.SyncReader
// interface holding a syncReaderAdapter over a nil store, which would pass the
// handler's `cfg.Sync == nil` check and then panic inside the first query instead
// of answering 503. That hazard is invisible to the compiler and invisible to a
// test that only checks the happy path, so it is pinned here and nowhere else.
// settingsViewFor's doc names the same hazard for the settings seam; this is the
// total-sync copy of the assertion.
//
// THE MAPPING THAT NEEDS A DATABASE IS NOT HERE. syncReaderAdapter holds a
// concrete *store.PG (ADR 0007 Decision 12 — the sync statements are not on the
// four-method store.Store interface), so a zero value answers store.ErrDisabled
// from both of its reads and cannot exercise a happy path. The two tests that
// prove web.SyncManifest's KDFParams and KDFSalt are POPULATED from
// sync_vault_keys live in sync_vault_test.go behind `integration`, which is where
// buildMigratedLiveApp already provides a migrated schema — and keeping them out
// of THIS file is what keeps `go test ./...` green with no Postgres.
package main

import (
	"errors"
	"reflect"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/web"
)

// TestSyncViewForNilStoreIsAnUntypedNil pins the property the website's 503 branch
// is built on: syncViewFor(nil) returns an interface that IS nil, not an interface
// holding a nil-valued adapter.
//
// THE FAILURE MODE IT PREVENTS, stated so the test cannot look redundant later.
// A literal `syncReaderAdapter{pg: nil}` in buildWeb would satisfy
// `cfg.Sync == nil` as FALSE — an interface value is nil only when both its type
// and its value are nil — so the route would answer 200, call a method on an
// adapter holding a nil store, and panic in a request goroutine. The check the
// handler performs is `== nil` on an interface, and only an untyped nil satisfies
// it.
//
// It is asserted two ways: `== nil`, which is the check the handler makes, and the
// reflect kind, which is the check that says WHY. A reader who sees only the first
// could delete it as a tautology; the second says the value is a nil interface
// rather than a nil inside one.
//
// THE TYPE ON THE RIGHT IS LOAD-BEARING AND IS SUPPRESSED EXPLICITLY, which is the
// first thing a reader questions about that line. staticcheck's QF1011 offers to
// drop it — "it will be inferred from the right-hand side" — and taking that offer
// is exactly the weakening this test is written to prevent: `reader :=
// syncViewFor(nil)` compiles against ANY return type the helper grows, so the
// `== nil` check below would keep passing while quietly asserting a fact about
// syncViewFor's signature rather than about the value, and the typed-nil hazard at
// the top of this file would be unmeasured. The annotation is what makes the test
// say `web.SyncReader` — the interface the handler's `cfg.Sync == nil` check is made
// against — regardless of what the helper returns.
//
// The restructures were tried first and none survives this repo's linter set: a
// same-type conversion (`reader := web.SyncReader(syncViewFor(nil))`) silences QF1011
// but is `unconvert`, which .golangci.yml enables; a typed parameter (`checkNil(
// syncViewFor(nil))`) silences both but moves the assertion into a helper, where the
// `== nil` check stops being the statement a reader of THIS test sees; and every
// other spelling that keeps the type names it somewhere else (a struct literal, a
// map assignment, an interface{} round trip) either loses the compile-time coupling
// or adds ceremony no reader gains. So the suppression is local, named, and reasoned.
//
//nolint:staticcheck // QF1011: dropping `web.SyncReader` would infer the helper's return type, which is the tautology this test exists to catch — see the note above.
func TestSyncViewForNilStoreIsAnUntypedNil(t *testing.T) {
	var reader web.SyncReader = syncViewFor(nil)

	if reader != nil {
		t.Fatalf("syncViewFor(nil) returned a non-nil web.SyncReader (%v), "+
			"so the handler's `cfg.Sync == nil` check would be false and the "+
			"route would panic instead of answering 503", reader)
	}

	// The reason, asserted separately: a typed nil has a non-invalid reflect kind
	// and a non-empty type, so this is the assertion that distinguishes the two
	// failures rather than restating the first.
	if kind := reflect.ValueOf(reader).Kind(); kind != reflect.Invalid {
		t.Errorf("reflect kind of syncViewFor(nil) = %s, want Invalid: a typed "+
			"nil interface would pass the `== nil` check above only by being "+
			"non-nil, and would panic on first use", kind)
	}
}

// TestSyncViewForRealStoreIsNotNilIsTheOtherHalf: the nil branch is the ONLY way
// to get a nil, so a non-nil store has to produce a usable seam. Without this the
// first test could pass against a function that always returned nil — which would
// answer 503 for every request rather than for the one deployment with no database.
//
// It asserts the interface is non-nil and that it is the adapter, which is what
// makes the pair complete: one half says nil cannot become typed, the other says a
// real store does not become nil.
func TestSyncViewForRealStoreIsNotNil(t *testing.T) {
	// A zero *store.PG is enough: the function decides on the POINTER, not on
	// whether the pool behind it is open, and a test must not need a database to
	// prove a wiring property. (store.Open answers store.Disabled when
	// LEVER_DATABASE_URL is unset, so a live *PG is what buildWeb passes; a zero
	// value has the same non-nil-ness.)
	reader := syncViewFor(&store.PG{})
	if reader == nil {
		t.Fatal("syncViewFor(&store.PG{}) returned nil, so the website would " +
			"answer 503 for every request rather than only for a no-database " +
			"deployment")
	}
	if _, ok := reader.(syncReaderAdapter); !ok {
		t.Errorf("syncViewFor returned %T, want syncReaderAdapter", reader)
	}
}

// TestSyncReaderAdapterWrappedVaultKeyPropagatesAStoreFailure pins the
// delivery seam's failure half WITHOUT a database: a disconnected store must
// answer an error, never a delivery that looks like "this human never
// enrolled".
//
// WHY THIS TEST AND NOT THE INTEGRATION ONE. A zero *store.PG has no pool, so
// ReadWrappedVaultKey answers store.ErrDisabled before any query — the cheapest
// way to reach the failure arm, and the reason it needs no LEVER_DATABASE_URL.
// The mapping half (base64 of a stored key) needs a real database and lives in
// sync_vault_test.go behind `integration`, beside the manifest-mapping tests.
//
// THE ASSERTION IS errors.Is, NOT A STRING: the adapter wraps the store's error
// with "lever: read wrapped vault key: %w", and the wrapped chain is what lets
// a caller tell "the database is gone" from "no row". A delivery that swallowed
// the error into ("", false, nil) would hide a dead database behind a miss and
// the browser would offer an unlock control that cannot work — the exact failure
// mode this adapter's doc warns about.
func TestSyncReaderAdapterWrappedVaultKeyPropagatesAStoreFailure(t *testing.T) {
	adapter := syncReaderAdapter{pg: &store.PG{}}

	key, found, err := adapter.WrappedVaultKeyFor(t.Context(), "user-1")
	if !errors.Is(err, store.ErrDisabled) {
		t.Errorf("WrappedVaultKeyFor against a disconnected store = (%q, %v, %v), want ErrDisabled: "+
			"a dead database must not read as \"this human never enrolled\"", key, found, err)
	}
	if key != "" || found {
		t.Errorf("WrappedVaultKeyFor against a disconnected store returned (%q, %v) alongside the "+
			"error, want \"\" and false: no key material may travel with a failure", key, found)
	}
	// The wrap names the operation and nothing else — no key byte, no salt, no
	// params. The handler logs the TYPE, but the adapter's own text must not
	// grow a secret on its own account either.
	if err == nil || !strings.Contains(err.Error(), "read wrapped vault key") {
		t.Errorf("WrappedVaultKeyFor's error = %v, want it to name the wrapped-key read", err)
	}
}
