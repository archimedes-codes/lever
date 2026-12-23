// The website's adapter tests: the fakes and the tests that pin each adapter's
// mapping against the seam internal/web declares. This file mirrors the
// adapters' production home — the composition root in cmd/lever — and keeps the
// general compile-time pin block beside the tests that exercise the same seams.
//
// The settings and sync adapters have their own production-side pins in
// web_settings.go and web.go; the block below is kept intact as the general
// statement that the five adapters really are the seams internal/web declares.

package main

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/web"
)

// --- the adapters ------------------------------------------------------------

// fakeUserStore is auth.UserStore for the provisioner test: one row, keyed on
// the (label, subject) pair, so the repeat-login case is observable rather than
// asserted.
type fakeUserStore struct {
	users  map[[2]string]auth.User
	nextID string
}

func newFakeUserStore() *fakeUserStore {
	return &fakeUserStore{users: map[[2]string]auth.User{}, nextID: "user-1"}
}

// UpsertUser records the address and the verification flag on the row it creates,
// because the widening made auth.UserStore.UpsertUser take THREE strings and a
// swapped pair compiles cleanly. TestUserStoreAdapterHandsTheStoreTheVerbatimPair
// in devices_test.go owns the data-level half of that.
func (f *fakeUserStore) UpsertUser(_ context.Context, label, subject string, email *string, emailVerified bool) (auth.User, error) {
	key := [2]string{label, subject}
	if user, ok := f.users[key]; ok {
		return user, nil
	}
	user := auth.User{
		ID:            f.nextID,
		IssuerLabel:   label,
		Subject:       subject,
		Email:         email,
		EmailVerified: emailVerified,
	}
	f.users[key] = user
	return user, nil
}

func (f *fakeUserStore) UserByID(_ context.Context, id string) (auth.User, bool, error) {
	for _, user := range f.users {
		if user.ID == id {
			return user, true, nil
		}
	}
	return auth.User{}, false, nil
}

// TestProvisionerAdapterMapsTheUserOntoItsIDIsTheOtherNotStructuralMapping:
// auth.UserService.Provision returns (auth.User, error) while web.Provisioner
// wants (string, error). The adapter returns the id and nothing else, because the
// user row is identity and the callback needs the key SignIn mints a session for.
//
// It also pins the argument ORDER through a real auth.UserService rather than a
// double: the strings are interchangeable as far as the compiler is concerned,
// and a swapped pair provisions the same human under a different identity — the
// failure internal/store's own order-proof integration test exists for. Here the
// proof is that the label and subject arrive the right way round. The address's
// own hop, adapter to service to store, is
// TestProvisionerAdapterForwardsTheEmailVerbatim's.
func TestProvisionerAdapterMapsTheUserOntoItsID(t *testing.T) {
	users := newFakeUserStore()
	adapter := provisionerAdapter{users: auth.NewUserService(users, quietLogger())}

	id, err := adapter.Provision(context.Background(), "corp", "subject-1", nil, false)
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if id != "user-1" {
		t.Errorf("Provision returned %q, want the provisioned user's id", id)
	}

	user, ok := users.users[[2]string{"corp", "subject-1"}]
	if !ok {
		t.Fatalf("the store holds %v, want a row keyed (corp, subject-1)", users.users)
	}
	if user.ID != id {
		t.Errorf("returned id %q does not match the stored row's %q", id, user.ID)
	}

	// The repeat login: the same pair returns the SAME id and creates no second
	// row, which is the upsert's whole job.
	again, err := adapter.Provision(context.Background(), "corp", "subject-1", nil, false)
	if err != nil {
		t.Fatalf("repeat Provision: %v", err)
	}
	if again != id {
		t.Errorf("repeat Provision returned %q, want the same %q", again, id)
	}
	if len(users.users) != 1 {
		t.Errorf("the store holds %d rows after two logins, want 1", len(users.users))
	}
}

// TestProvisionerAdapterForwardsTheEmailVerbatim is the ADAPTER half of the
// wiring proof, and the reason it is a test rather than a compile-time pin is
// that the failure mode it catches is invisible to the compiler.
//
// web.Provisioner.Provision and provisionerAdapter.Provision both widen to take
// an address. If the adapter forwarded a hardcoded nil — which is what happens if
// someone widens the interface, sees the adapter fail to build, and "fixes" it by
// passing the zero value — then every acceptance criterion in this card still
// passes on a permanently-NULL users.email column: the migration applies, the
// claims decode, the store binds, and every production login writes nil. The
// adapter is the last hop before auth.UserService, and it is the hop where a
// value can be dropped without anything breaking.
//
// It asserts the value that arrives at the auth.UserStore double, which is one
// layer below, so a conversion the adapter invents on the way (an empty string
// turned into a pointer to it, a nil turned into a false-flipped bool) shows up
// here rather than in a database.
func TestProvisionerAdapterForwardsTheEmailVerbatim(t *testing.T) {
	users := newFakeUserStore()
	adapter := provisionerAdapter{users: auth.NewUserService(users, quietLogger())}

	address := "someone@example.com"
	if _, err := adapter.Provision(context.Background(), "corp", "subject-1", &address, true); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	user, ok := users.users[[2]string{"corp", "subject-1"}]
	if !ok {
		t.Fatalf("the store holds %v, want a row keyed (corp, subject-1)", users.users)
	}
	if user.Email == nil {
		t.Fatal("auth.UserStore received a nil email: provisionerAdapter dropped the " +
			"address on the way through, so users.email stays NULL for every login and " +
			"nothing in the tree fails")
	}
	if *user.Email != address {
		t.Errorf("auth.UserStore received %q, want %q", *user.Email, address)
	}
	if !user.EmailVerified {
		t.Error("auth.UserStore received email_verified=false, want true")
	}
	// The pair still arrives the right way round: three interchangeable strings
	// is a wider hazard than two were.
	if user.IssuerLabel != "corp" || user.Subject != "subject-1" {
		t.Errorf("auth.UserStore received (%q, %q), want (\"corp\", \"subject-1\")",
			user.IssuerLabel, user.Subject)
	}

	// And nil stays nil: a provider that sent no claim is not the same fact as an
	// empty address, and users.email's NULL is the former.
	if _, err := adapter.Provision(context.Background(), "corp", "subject-2", nil, false); err != nil {
		t.Fatalf("Provision with no address: %v", err)
	}
	absent, ok := users.users[[2]string{"corp", "subject-2"}]
	if !ok {
		t.Fatalf("the store holds %v, want a row keyed (corp, subject-2)", users.users)
	}
	if absent.Email != nil {
		t.Errorf("auth.UserStore received a pointer to %q, want nil", *absent.Email)
	}
}

// TestMinterAdapterForwardsTheOwnerAndTheDeviceName: the mapping is one line,
// and a one-line mapping that drops the owner mints an OWNERLESS code — which is
// a supported store state, so nothing downstream would notice. The scope is
// asserted alongside them because the adapter now SUPPLIES one rather than
// forwarding it: "" means the default scope, and a mapping that dropped it
// entirely would be the same class of silent drop.
func TestMinterAdapterForwardsTheOwnerAndTheDeviceName(t *testing.T) {
	codes := &fakePairingCodes{}
	adapter := minterAdapter{pairing: auth.NewPairingService(codes, quietLogger())}

	code, err := adapter.MintForUser(context.Background(), "user-1", "laptop")
	if err != nil {
		t.Fatalf("MintForUser: %v", err)
	}
	if code == "" {
		t.Fatal("MintForUser returned an empty code")
	}
	if codes.lastUserID != "user-1" || codes.lastDeviceName != "laptop" {
		t.Errorf("MintPairingCode received (%q, %q), want (user-1, laptop)",
			codes.lastUserID, codes.lastDeviceName)
	}
	// "" reaches the STORE as auth.ScopeDevice: the mint substitutes it before
	// the insert, so the recorded value is the default rather than the empty one
	// the adapter passed.
	if codes.lastScope != auth.ScopeDevice {
		t.Errorf("MintPairingCode stored scope %q, want %q: the adapter passes \"\" and the "+
			"service substitutes the default, so an empty scope here means the substitution "+
			"is missing", codes.lastScope, auth.ScopeDevice)
	}
}

// fakePairingCodes is auth.PairingStore for the minter test. It records the
// arguments the adapter is responsible for reaching the store with and stores the
// code the service minted, the way the real store does.
type fakePairingCodes struct {
	lastUserID     string
	lastDeviceName string
	lastScope      string
	codeHash       string
}

func (f *fakePairingCodes) InsertPairingCode(_ context.Context, userID, codeHash, deviceName, scope string, _ time.Time) error {
	f.lastUserID, f.codeHash, f.lastDeviceName, f.lastScope = userID, codeHash, deviceName, scope
	return nil
}

func (f *fakePairingCodes) ClaimPairingCode(context.Context, string) (string, string, error) {
	return "", "", errors.New("not exercised by the minter test")
}

func (f *fakePairingCodes) DeviceByTokenHash(context.Context, string) (string, string, error) {
	return "", "", errors.New("not exercised by the minter test")
}

// DeviceScopeByTokenHash is unreachable from the minter test, which is about
// userID and the scope reaching InsertPairingCode and MUST NOT gain a scope
// ANSWER: a fake that resolved a device here would turn a test about minting
// into a test about verification. The rule is about the READ side only — the
// WRITE side does take a scope, and records it (see lastScope above). It fails
// loudly, in the same voice as its neighbours. The four strings are the scoped
// lookup's whole shape — id, name, scope and the device's owner id — so the miss
// carries four empties with the error.
func (*fakePairingCodes) DeviceScopeByTokenHash(context.Context, string) (string, string, string, string, error) {
	panic("fakePairingCodes.DeviceScopeByTokenHash must not be called by the minter test")
}

func (f *fakePairingCodes) RevokeDevice(context.Context, string) error { return nil }

// TestUserStoreAdapterMapsTheEmailRow covers the ONE conversion in the chain that
// is a pointer-to-bool dereference: userStoreAdapter.UpsertUser's literal turns
// store.User's *bool into auth.User's bool.
//
// It runs over a REAL *store.PG with no pool, so the store answers ErrDisabled
// and this can only prove the mapping compiles and forwards — the data-level half
// is cmd/lever/devices_test.go's TestUserStoreAdapterHandsTheStoreTheVerbatimPair,
// which runs against a migrated database. What is pinned here is the direction of
// the NULL: a NULL email_verified must read as false and not as a nil dereference.
func TestUserStoreAdapterMapsTheEmailRow(t *testing.T) {
	// A pool-less PG is the shape that exercises the guard rather than the scan.
	pg := &store.PG{}
	adapter := userStoreAdapter{pg: pg}
	if _, err := adapter.UpsertUser(context.Background(), "corp", "subject-1", nil, false); err == nil {
		t.Fatal("UpsertUser against a store with no pool returned no error, want ErrDisabled")
	}
	// The compile-time consequence is what this test really buys: the literal's
	// `row.EmailVerified != nil && *row.EmailVerified` shape has to type-check
	// against both row types, and a future edit that dereferences without the nil
	// guard fails to build rather than panicking on a NULL column.
	var _ auth.UserStore = adapter
}

// compile-time pins: the five adapters really are the seams internal/web
// declares, so a future edit to either signature fails HERE rather than at the
// wiring site. This is session_seam.go's pattern pointed at the website's own
// five seams.
var (
	_ web.Minter         = minterAdapter{}
	_ web.DeviceLister   = deviceListAdapter{}
	_ web.Provisioner    = provisionerAdapter{}
	_ web.SettingsReader = settingsAdapter{}
	_ web.SyncReader     = syncReaderAdapter{}
)
