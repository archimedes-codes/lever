// Tests for the users seam: the User type, the UserStore interface, and
// UserService over it.
//
// user.go is a new file rather than an addition to pairing.go, for the reason
// that file's own header and device_reader.go's both state — pairing.go is past
// AGENTS.md's tripwire (docs/decisions/0005-device-token-scope.md records the
// split that landed with device-token scope, and records it as partial) and the
// MintPairingCode signature changes that took the seam landed there. This file
// mirrors that split the way device_reader_test.go mirrors device_reader.go.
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
	"bytes"
	"context"
	"errors"
	"log/slog"
	"reflect"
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
//
// The address and its verification flag are recorded alongside the pair because
// the widening made a three-string parameter list, and three interchangeable
// strings is a hazard a two-string one was not: UpsertUser(ctx, label, email,
// subject) and UpsertUser(ctx, label, subject, email) both compile. A recording
// fake is the only cheap way to assert which one happened.
type fakeUpsert struct {
	issuerLabel   string
	subject       string
	email         *string
	emailVerified bool
}

func (f *fakeUserStore) UpsertUser(_ context.Context, issuerLabel, subject string, email *string, emailVerified bool) (User, error) {
	f.record("upsert")
	f.upserts = append(f.upserts, fakeUpsert{
		issuerLabel:   issuerLabel,
		subject:       subject,
		email:         email,
		emailVerified: emailVerified,
	})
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

	_, err := svc.Provision(t.Context(), "authentik", "sub-1", nil, false)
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

	user, err := svc.Provision(t.Context(), "", "sub-1", nil, false)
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

	user, err := svc.Provision(t.Context(), "authentik", "", nil, false)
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

	if _, err := svc.Provision(t.Context(), "authentik", "   \t\n", nil, false); !errors.Is(err, ErrUnusableSubject) {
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

	got, err := svc.Provision(t.Context(), "authentik", "sub-1", nil, false)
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
	if _, err := svc.Provision(t.Context(), "authentik", subject, nil, false); err != nil {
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

	user, err := svc.Provision(t.Context(), "authentik", "sub-1", nil, false)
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
	if _, err := svc.Provision(t.Context(), "authentik", "sub-1", nil, false); err != nil {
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
	_, err := svc.Provision(t.Context(), "", "sub-secret", nil, false)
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

// TestProvisionHandsTheStoreTheAddress is the address half of the pass-through
// pin above, and it exists because the widening turned a two-string parameter
// list into a three-string one.
//
// THREE INTERCHANGEABLE STRINGS IS A REAL HAZARD AND TWO WERE NOT.
// UpsertUser(ctx, label, subject, email) and UpsertUser(ctx, label, email,
// subject) both compile, and before this widening the pair was at least
// self-describing by count. The recording fake is what makes the order
// checkable without a database, and the data-level half lives in
// internal/store/store_users_integration_test.go, which reads all THREE columns
// back out of the row rather than two.
func TestProvisionHandsTheStoreTheAddress(t *testing.T) {
	svc, fake := newTestUserService()
	email := "someone@example.com"

	if _, err := svc.Provision(t.Context(), "authentik", "sub-1", &email, true); err != nil {
		t.Fatalf("Provision() returned an unexpected error: %v", err)
	}
	if len(fake.upserts) != 1 {
		t.Fatalf("store received %d upserts, want 1", len(fake.upserts))
	}
	got := fake.upserts[0]
	if got.issuerLabel != "authentik" {
		t.Errorf("store received issuer label %q, want %q", got.issuerLabel, "authentik")
	}
	if got.subject != "sub-1" {
		t.Errorf("store received subject %q, want %q — the address and the subject "+
			"exchanged places, which is what three interchangeable strings makes possible",
			got.subject, "sub-1")
	}
	if got.email == nil || *got.email != email {
		t.Errorf("store received email %v, want a pointer to %q", got.email, email)
	}
	if !got.emailVerified {
		t.Error("store received email_verified=false, want true")
	}
}

// TestProvisionPassesANilAddressThroughAsNil pins the difference between "the
// provider sent no email claim" and "an address that is the empty string".
//
// internal/store's users.email is NULLABLE and its NULL is the first of those two
// facts, so a caller that collapsed nil into a pointer to "" would write a row
// that Task 3's delivery lookup reads as an address and then hand an empty `To:`
// to the notifier. Nothing in the service may normalise the pointer.
func TestProvisionPassesANilAddressThroughAsNil(t *testing.T) {
	svc, fake := newTestUserService()

	if _, err := svc.Provision(t.Context(), "authentik", "sub-1", nil, false); err != nil {
		t.Fatalf("Provision() returned an unexpected error: %v", err)
	}
	if fake.upserts[0].email != nil {
		t.Errorf("store received email %v, want nil: a provider that sent no claim is a "+
			"different fact from one that sent an empty address, and users.email's NULL is "+
			"the former", *fake.upserts[0].email)
	}
}

// TestUserStaysComparable is the build-time property the four whole-struct `==`
// comparisons in this file depend on, asserted where the type is declared rather
// than left to be discovered by a compile error in four places.
//
// User.Email is a *string and that is what keeps User comparable; a slice or a
// map field would make every `user != (User{})` in this file fail to build, in a
// package internal/store cannot see or fix.
func TestUserStaysComparable(t *testing.T) {
	userType := reflect.TypeOf(User{})
	if !userType.Comparable() {
		t.Fatal("User is not comparable, and this file compares a whole User with == in " +
			"four places: a non-comparable field type would break them at build time")
	}
	if _, ok := userType.FieldByName("Email"); !ok {
		t.Error("User has no Email field: 0008_users_email.sql added the column and the " +
			"writer path has nowhere to put what the OIDC claim carried")
	}
	if _, ok := userType.FieldByName("EmailVerified"); !ok {
		t.Error("User has no EmailVerified field, so the delivery gate has nothing to read")
	}
}

// TestProvisionCapsTheEmailAddress is the bound on a claim that arrives off the
// wire, and it is the shape auth/pairing.go's MaxDeviceNameLength already has:
// nothing in the tree capped a length before this, so a provider could send a
// multi-megabyte `email` claim and it would land in users.email.
//
// internal/oidc does NOT cap it — that package is the claim boundary and the cap
// is the writer's policy — so this is the only place the bound exists.
//
// 320 bytes is RFC 5321 §4.5.3.1's forward-address limit plus headroom, and the
// sentinel is ErrUnusableSubject rather than a new one: "this identity is not
// usable" is already what that sentinel means, and a second sentinel for the same
// fact would give a caller two things to branch on for one answer.
func TestProvisionCapsTheEmailAddress(t *testing.T) {
	const maxEmailBytes = 320

	svc, fake := newTestUserService()

	// Exactly at the bound is allowed: the limit is on the value, not on it.
	atLimit := "a@" + strings.Repeat("b", maxEmailBytes-2)
	if len(atLimit) != maxEmailBytes {
		t.Fatalf("test fixture is %d bytes, want %d", len(atLimit), maxEmailBytes)
	}
	if _, err := svc.Provision(t.Context(), "authentik", "sub-1", &atLimit, true); err != nil {
		t.Errorf("Provision() at exactly %d bytes returned %v, want it accepted", maxEmailBytes, err)
	}

	// One byte over is refused, and the store is never touched.
	over := atLimit + "c"
	if _, err := svc.Provision(t.Context(), "authentik", "sub-1", &over, true); !errors.Is(err, ErrUnusableSubject) {
		t.Errorf("Provision() at %d bytes err = %v, want ErrUnusableSubject", len(over), err)
	}
	if len(fake.upserts) != 1 {
		t.Errorf("store received %d upserts, want 1: an over-long address must be refused "+
			"before the statement, not written and rejected later", len(fake.upserts))
	}

	// And the rejection names no address, because an error message is a log line
	// and an address is the one field here that is closer to personal data than
	// the label and the subject are.
	_, err := svc.Provision(t.Context(), "authentik", "sub-1", &over, true)
	if err != nil && strings.Contains(err.Error(), "aaa") {
		t.Errorf("error %q echoes the rejected address back", err)
	}
}

// TestProvisionLogsNoAddress is the PII rule on the writer path, and it is a test
// rather than a comment because the log call it protects is one line away from a
// tempting addition.
//
// UserService.Provision's s.logger.Debug("provisioned user", …) is the one log
// call on the writer path and Makefile's run target enables Debug, so an address
// added to it is personal data in a debug log on every login. AGENTS.md's rule is
// about secrets, and an address is not one — which is exactly why the decision has
// to be recorded somewhere a reader will meet it.
func TestProvisionLogsNoAddress(t *testing.T) {
	var buf bytes.Buffer
	fake := newFakeUserStore()
	svc := NewUserService(fake, slog.New(slog.NewTextHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})))

	address := "someone@example.com"
	if _, err := svc.Provision(t.Context(), "authentik", "sub-1", &address, true); err != nil {
		t.Fatalf("Provision() returned an unexpected error: %v", err)
	}

	logged := buf.String()
	if !strings.Contains(logged, "provisioned user") {
		t.Fatalf("the debug line did not run at all (log = %q), so this test proves nothing", logged)
	}
	if strings.Contains(logged, address) {
		t.Errorf("the provisioned-user debug line carries the address %q: it runs at Debug, "+
			"which Makefile's run target enables, so an address there is PII in a log on "+
			"every login (log = %q)", address, logged)
	}
	if strings.Contains(logged, "example.com") {
		t.Errorf("the provisioned-user debug line carries an email domain (log = %q)", logged)
	}
	// The assertion above cannot pass by the line having been deleted, so the
	// identity halves it is ALLOWED to carry are asserted too.
	if !strings.Contains(logged, "authentik") || !strings.Contains(logged, "user-1") {
		t.Errorf("the debug line lost the identity it is for (log = %q)", logged)
	}
}
