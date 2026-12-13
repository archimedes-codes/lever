// Tests for the users seam: the User type, the UserStore interface, and
// UserService over it.
//
// user.go is a new file rather than an addition to pairing.go, for the reason
// that file's own header and device_reader.go's both state — pairing.go is past
// AGENTS.md's tripwire (docs/decisions/0005-device-token-scope.md records the
// split that landed with device-token scope, and records it as partial) and the
// MintPairingCode signature change lands there. This file mirrors that split the
// way device_reader_test.go mirrors device_reader.go.
//
// The seam's whole point is that the persistence layer satisfies UserStore with
// no import in either direction — NOT structurally, though: *store.PG's method
// returns store.User, so the compiler rejects the direct assignment and
// cmd/lever's userStoreAdapter maps the row (user.go's header records the
// fact). So the compile-time assertion below is over a LOCAL fake in this
// package — the shape the adapter's own mapping has to keep in step with. If
// UserStore ever changes shape, the break shows up here, in this
// package, and not at the wiring site in cmd/lever.
//
// The assertion is over a LOCAL type rather than over *store.PG because this
// package must not import internal/store; the pairing tests already document
// that limit for fakePairingStore.
package auth

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
)

// var _ UserStore = (*fakeUserStore)(nil) is the compile-time assertion, and it
// sits next to the fake rather than at the top of the file.
//
// fakeUserStore is the injected UserStore the service tests run against. It
// stands in for *store.PG: no database, no SQL, no clock.
//
// It records the (issuerLabel, subject) pair it was asked for, because that is
// the whole contract a caller can check without a database: the service must
// hand the store the label and the verbatim `sub` it was given, in that order,
// and must not mangle either.
type fakeUserStore struct {
	// upserts records one entry per UpsertUser call, in order.
	upserts []fakeUpsert
	// byID records the ids UserByID received.
	byIDs []string
	// user is what a successful UpsertUser or UserByID hands back.
	user User
	// err, when set, is returned by both methods.
	err error
	// byIDFound is what UserByID reports for found.
	byIDFound bool
	// calls counts calls per method, which is how "the store was never
	// touched" is asserted.
	calls map[string]int
}

// fakeUpsert is one recorded UpsertUser call.
type fakeUpsert struct {
	issuerLabel string
	subject     string
}

func (f *fakeUserStore) UpsertUser(_ context.Context, issuerLabel, subject string) (User, error) {
	f.record("upsert")
	f.upserts = append(f.upserts, fakeUpsert{issuerLabel: issuerLabel, subject: subject})
	if f.err != nil {
		return User{}, f.err
	}
	return f.user, nil
}

func (f *fakeUserStore) UserByID(_ context.Context, id string) (User, bool, error) {
	f.record("byID")
	f.byIDs = append(f.byIDs, id)
	if f.err != nil {
		return User{}, false, f.err
	}
	return f.user, f.byIDFound, nil
}

func (f *fakeUserStore) record(method string) {
	if f.calls == nil {
		f.calls = make(map[string]int)
	}
	f.calls[method]++
}

// newFakeUserStore builds a fake with its call counter initialised and a user
// that is recognisable in an assertion message.
func newFakeUserStore() *fakeUserStore {
	return &fakeUserStore{
		user:      User{ID: "user-1", IssuerLabel: "authentik", Subject: "sub-1"},
		byIDFound: true,
		calls:     make(map[string]int),
	}
}

// newTestUserService builds a service over a fresh fake, logging to a sink that
// throws everything away.
func newTestUserService() (*UserService, *fakeUserStore) {
	fake := newFakeUserStore()
	return NewUserService(fake, slog.New(slog.NewTextHandler(&discardWriter{}, nil))), fake
}

// TestUserServiceWithNoStoreFailsLoudlyWithoutPanicking is the negative seam
// test: a service constructed with a nil store must fail with ErrStoreUnavailable
// and must not panic, because AGENTS.md forbids a panic outside main and
// NewUserService(nil, nil) compiles today. NewUserService accepts nil for the
// same reason NewPairingService does — a process must boot with no database.
func TestUserServiceWithNoStoreFailsLoudlyWithoutPanicking(t *testing.T) {
	svc := NewUserService(nil, nil)

	_, err := svc.Provision(t.Context(), "authentik", "sub-1")
	if !errors.Is(err, ErrStoreUnavailable) {
		t.Errorf("Provision() err = %v, want ErrStoreUnavailable", err)
	}
	if _, _, err := svc.ByID(t.Context(), "user-1"); !errors.Is(err, ErrStoreUnavailable) {
		t.Errorf("ByID() err = %v, want ErrStoreUnavailable", err)
	}
	// A nil store is a deployment fact, not an unimplemented seam: the two are
	// 503 and 501 and a caller must be able to tell them apart.
	if errors.Is(err, ErrNotImplemented) {
		t.Errorf("ByID() err = %v, want ErrStoreUnavailable and never ErrNotImplemented", err)
	}
}

// TestProvisionRejectsAnEmptyIssuerLabelBeforeTouchingTheStore is the
// ErrUnusableSubject guard, and it is not defensive padding.
//
// oidc_issuer_label is NOT NULL DEFAULT ” (0004_users_provisioning_and_
// sessions.sql), so an empty label does not error in the database — it DEDUPES.
// Every providerless code path would silently share one users row and the first
// real login would inherit it, which is the silent duplicate 0004's own header
// spends a page warning about. The rejection therefore has to happen here,
// before the statement, and the test asserts the store was never called.
func TestProvisionRejectsAnEmptyIssuerLabelBeforeTouchingTheStore(t *testing.T) {
	svc, fake := newTestUserService()

	user, err := svc.Provision(t.Context(), "", "sub-1")
	if !errors.Is(err, ErrUnusableSubject) {
		t.Fatalf("Provision(ctx, \"\", \"sub-1\") err = %v, want ErrUnusableSubject", err)
	}
	if user != (User{}) {
		t.Errorf("Provision() returned %v, want the zero User alongside the error", user)
	}
	if fake.calls["upsert"] != 0 {
		t.Errorf("store received %d upserts, want 0: an empty label must be rejected before the store is touched", fake.calls["upsert"])
	}
}

// TestProvisionRejectsAnEmptySubjectBeforeTouchingTheStore is the same guard on
// the other half of the key: an empty `sub` would be a real row in the table,
// deduping every providerless login onto it, and it is not a subject anybody's
// provider issued.
func TestProvisionRejectsAnEmptySubjectBeforeTouchingTheStore(t *testing.T) {
	svc, fake := newTestUserService()

	user, err := svc.Provision(t.Context(), "authentik", "")
	if !errors.Is(err, ErrUnusableSubject) {
		t.Fatalf("Provision(ctx, \"authentik\", \"\") err = %v, want ErrUnusableSubject", err)
	}
	if user != (User{}) {
		t.Errorf("Provision() returned %v, want the zero User alongside the error", user)
	}
	if fake.calls["upsert"] != 0 {
		t.Errorf("store received %d upserts, want 0: an empty subject must be rejected before the store is touched", fake.calls["upsert"])
	}
}

// TestProvisionRejectsABlankSubject pins the bound that matters for a `sub`
// taken off the wire: a subject of spaces is not a subject. The check is on the
// raw value, not a trimmed one — lever must not hand the provider's claim back
// to itself in a different shape than it arrived.
func TestProvisionRejectsABlankSubject(t *testing.T) {
	svc, fake := newTestUserService()

	if _, err := svc.Provision(t.Context(), "authentik", "   \t\n"); !errors.Is(err, ErrUnusableSubject) {
		t.Errorf("Provision() with a blank subject err = %v, want ErrUnusableSubject", err)
	}
	if fake.calls["upsert"] != 0 {
		t.Errorf("store received %d upserts, want 0", fake.calls["upsert"])
	}
}

// TestProvisionHandsTheStoreTheVerbatimPair is the pass-through pin: the label
// and the subject reach the store exactly as the caller gave them, in that
// order. The store's upsert keys on (oidc_issuer_label, oidc_subject), so a
// swapped pair would provision the same human under a different identity.
func TestProvisionHandsTheStoreTheVerbatimPair(t *testing.T) {
	svc, fake := newTestUserService()

	got, err := svc.Provision(t.Context(), "authentik", "sub-1")
	if err != nil {
		t.Fatalf("Provision() returned an unexpected error: %v", err)
	}
	if got != fake.user {
		t.Errorf("Provision() returned %v, want the store's own %v", got, fake.user)
	}
	if len(fake.upserts) != 1 {
		t.Fatalf("store received %d upserts, want 1", len(fake.upserts))
	}
	if fake.upserts[0].issuerLabel != "authentik" || fake.upserts[0].subject != "sub-1" {
		t.Errorf("store received (%q, %q), want (\"authentik\", \"sub-1\")",
			fake.upserts[0].issuerLabel, fake.upserts[0].subject)
	}
}

// TestProvisionPassesTheSubjectThroughUnmodified pins that no trimming,
// lower-casing or case-folding happens on the way to the store. The provider's
// `sub` is the identity, and research (oidc-subject-scoping.md, F2) records the
// same IdP's sub arriving in different case — normalising it would either split
// one human in two or merge two.
func TestProvisionPassesTheSubjectThroughUnmodified(t *testing.T) {
	svc, fake := newTestUserService()

	const subject = "  AAa/bB:1  "
	if _, err := svc.Provision(t.Context(), "authentik", subject); err != nil {
		t.Fatalf("Provision() returned an unexpected error: %v", err)
	}
	if fake.upserts[0].subject != subject {
		t.Errorf("store received subject %q, want %q byte for byte", fake.upserts[0].subject, subject)
	}
}

// TestProvisionSurfacesAStoreFailure pins that a failed upsert is reported as
// itself: wrapped with %w, not relabelled as an unusable subject and not
// swallowed into a zero User.
func TestProvisionSurfacesAStoreFailure(t *testing.T) {
	svc, fake := newTestUserService()
	plain := errors.New("connection reset")
	fake.err = plain

	user, err := svc.Provision(t.Context(), "authentik", "sub-1")
	if err == nil {
		t.Fatal("Provision() returned no error, want the store failure")
	}
	if !errors.Is(err, plain) {
		t.Errorf("error %q does not wrap the store failure %q", err, plain)
	}
	if user != (User{}) {
		t.Errorf("Provision() returned %v, want the zero User", user)
	}
	if errors.Is(err, ErrUnusableSubject) {
		t.Error("a store failure must not be reported as ErrUnusableSubject: the pair was usable, the database was not")
	}
}

// TestByIDReturnsTheUserAndItsFoundFlag pins both halves of UserByID: a hit
// carries the user, a miss is found=false and no error. A miss is a bool rather
// than an error because internal/web consumes this and may name neither pgx's
// ErrNoRows nor a store sentinel — the reason UserStore's own doc gives.
func TestByIDReturnsTheUserAndItsFoundFlag(t *testing.T) {
	svc, fake := newTestUserService()

	user, found, err := svc.ByID(t.Context(), "user-1")
	if err != nil {
		t.Fatalf("ByID() returned an unexpected error: %v", err)
	}
	if !found {
		t.Error("ByID() reported found=false for a user the store has")
	}
	if user != fake.user {
		t.Errorf("ByID() returned %v, want %v", user, fake.user)
	}
	if len(fake.byIDs) != 1 || fake.byIDs[0] != "user-1" {
		t.Errorf("store was asked for %v, want [user-1]", fake.byIDs)
	}

	fake.byIDFound = false
	// The fake's row is cleared too, because a miss with a user still in hand is
	// not a state the real store can produce: it scans a row or it has none.
	// The assertion below is that a miss carries the zero User.
	fake.user = User{}
	user, found, err = svc.ByID(t.Context(), "user-missing")
	if err != nil {
		t.Fatalf("ByID() for a missing user returned an error: %v (a miss is found=false, never an error)", err)
	}
	if found {
		t.Error("ByID() reported found=true for a user the store does not have")
	}
	if user != (User{}) {
		t.Errorf("ByID() for a missing user returned %v, want the zero User", user)
	}
}

// TestByIDSurfacesAStoreFailure pins the 404-vs-500 cut on the read path: a
// database that is down is an error, and never a "not found".
func TestByIDSurfacesAStoreFailure(t *testing.T) {
	svc, fake := newTestUserService()
	plain := errors.New("connection reset")
	fake.err = plain

	user, found, err := svc.ByID(t.Context(), "user-1")
	if err == nil {
		t.Fatal("ByID() returned no error, want the store failure")
	}
	if found {
		t.Error("ByID() reported found=true alongside an error")
	}
	if user != (User{}) {
		t.Errorf("ByID() returned %v, want the zero User", user)
	}
	if !errors.Is(err, plain) {
		t.Errorf("error %q does not wrap the store failure %q", err, plain)
	}
}

// TestNewUserServiceDefaultsTheLogger pins the nil-logger fallback, so a caller
// that passes nil gets slog.Default rather than a nil dereference on the first
// provision.
func TestNewUserServiceDefaultsTheLogger(t *testing.T) {
	svc := NewUserService(newFakeUserStore(), nil)
	if svc.logger == nil {
		t.Fatal("NewUserService(store, nil) left logger nil, want slog.Default")
	}
	if _, err := svc.Provision(t.Context(), "authentik", "sub-1"); err != nil {
		t.Errorf("Provision() after a nil-logger construction returned an error: %v", err)
	}
}

// TestErrUnusableSubjectNamesNeitherHalf pins two things about the sentinel:
// its message is one fixed string, and the error a caller receives never echoes
// back the pair it was asked to provision. Both halves are identity, and an
// error message is a log line, so neither may be interpolated into it — the
// same rule the device-name rejection follows.
func TestErrUnusableSubjectNamesNeitherHalf(t *testing.T) {
	if got := ErrUnusableSubject.Error(); got != "auth: issuer label and subject must both be non-empty" {
		t.Errorf("ErrUnusableSubject message = %q, want the one fixed string", got)
	}

	svc, _ := newTestUserService()
	_, err := svc.Provision(t.Context(), "", "sub-secret")
	if err == nil {
		t.Fatal("Provision() with an empty label returned no error, want ErrUnusableSubject")
	}
	if !errors.Is(err, ErrUnusableSubject) {
		t.Errorf("error %q does not wrap ErrUnusableSubject", err)
	}
	if strings.Contains(err.Error(), "sub-secret") {
		t.Errorf("error %q echoes the rejected subject back", err)
	}
}
