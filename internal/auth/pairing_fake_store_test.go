// The fake PairingStore the service tests run against, and the four
// store-shaped claim sentinels it injects. It is split from
// pairing_service_test.go so each file stays a single readable subject: this
// one is the test double, that one is the tests.
package auth

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// The fake stands in for *store.PG, so it must satisfy the same interface the
// real store satisfies. If PairingStore changes shape, this is where the break
// shows up — at compile time, in this package, not at the wiring site.
var _ PairingStore = (*fakePairingStore)(nil)

// The four claim sentinels internal/store declares. They are NOT auth's, and
// their messages must not be copied from the auth.ErrCode* declarations:
// errors.Is matches by IDENTITY, not by message, so a test that injects an
// auth value proves nothing about the real store's value — and a test that
// injects a fresh errors.New with store-shaped text proves nothing either,
// because two errors.New calls are never equal even when their strings match.
// These four are what the service's %w pass-through must survive unchanged:
// internal/server, the only package that imports both, matches on these values
// (or the real store's, which are distinct values again) and never on an auth
// one.
var (
	errStoreCodeExpired  = errors.New("store: pairing code has expired")
	errStoreCodeConsumed = errors.New("store: pairing code has already been claimed")
	errStoreCodeUnknown  = errors.New("store: pairing code is not claimable")
	errStoreCodeNotFound = errors.New("store: pairing code not found")
)

// fakePairingStore is the injected PairingStore the service is tested against.
// It stands in for *store.PG: no database, no SQL, no clock dependency beyond
// the expiresAt it is handed.
type fakePairingStore struct {
	// mu guards every field. The service does not spawn goroutines today, but
	// a fake that cannot be shared safely is a fake someone will share
	// unsafely later.
	mu sync.Mutex

	// codes maps a code hash to what a claim of it should do. The map is the
	// whole table: minting is an insert, so no minted code has to be
	// constructed by hand.
	codes map[string]fakeCode
	// devices maps a token hash to the device that holds it. Populated by a
	// successful claim, which is how a mint-then-claim-then-verify test chains
	// without a database.
	devices map[string]Device
	// revoked records the device ids passed to RevokeDevice.
	revoked []string
	// insertErr, claimErr, lookupErr and revokeErr, when set, are returned for
	// every call to the matching method.
	insertErr error
	claimErr  error
	lookupErr error
	revokeErr error
	// inserts records what InsertPairingCode received, so a test can assert on
	// the hash, the TTL and the sanitised name without a database.
	inserts []fakeInsert
	// lookups records the token hash DeviceByTokenHash received, so a test can
	// assert plaintext never crosses the boundary.
	lookups []string
	// mints records every token the fake generated during a successful claim,
	// in order. The "must not re-hash" test compares the service's returned
	// token against it byte-for-byte: the service must pass the store's
	// plaintext through and must not hash it again.
	mints []string
	// calls counts calls per method, which is how "the store was never
	// touched" is asserted.
	calls map[string]int
}

// fakeCode is one row of the fake's pairing_codes table.
type fakeCode struct {
	// userID is the owner the code was minted for, "" when it was minted for no
	// one. The fake's devices table copies it onto the device at claim time,
	// which is the shape devices.user_id has: the owner is recorded on the code
	// and inherited by the row the claim creates.
	userID string
	// deviceName is the name the row was minted with.
	deviceName string
	// scope is the scope the row was minted with, and the claim copies it onto
	// the device it creates exactly as *store.PG's claim does. It is PER ROW
	// rather than read off the most recent insert because ClaimPairingCode is
	// handed a code hash and not an index: two mints with different scopes must
	// not cross, and only a per-row field can answer "which scope did THIS code
	// carry?".
	scope string
	// expiresAt is the row's expiry, compared against the test's clock.
	expiresAt time.Time
	// consumed, when true, means the code has already been claimed.
	consumed bool
}

// fakeInsert is one recorded InsertPairingCode call.
type fakeInsert struct {
	userID     string
	codeHash   string
	deviceName string
	scope      string
	expiresAt  time.Time
}

func (f *fakePairingStore) InsertPairingCode(_ context.Context, userID, codeHash, deviceName, scope string, expiresAt time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.record("insert")
	f.inserts = append(f.inserts, fakeInsert{
		userID: userID, codeHash: codeHash, deviceName: deviceName,
		scope: scope, expiresAt: expiresAt,
	})
	if f.insertErr != nil {
		return f.insertErr
	}
	// The fake stores the key it was handed and never re-hashes it: the
	// service is the layer that hashes, so the key is already a hash.
	f.codes[codeHash] = fakeCode{
		userID: userID, deviceName: deviceName,
		scope: scope, expiresAt: expiresAt,
	}
	return nil
}

func (f *fakePairingStore) ClaimPairingCode(_ context.Context, codeHash string) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.record("claim")
	if f.claimErr != nil {
		return "", "", f.claimErr
	}
	row, ok := f.codes[codeHash]
	if !ok {
		// The never-inserted hash: the fourth state, distinct from
		// "unknown". Wrapped with %w so errors.Is matches it by identity,
		// exactly as the real store's claim classifier does.
		return "", "", fmt.Errorf("store: claim pairing code: %w", errStoreCodeNotFound)
	}
	if row.consumed {
		return "", "", fmt.Errorf("store: claim pairing code: %w", errStoreCodeConsumed)
	}
	if !time.Now().Before(row.expiresAt) {
		return "", "", fmt.Errorf("store: claim pairing code: %w", errStoreCodeExpired)
	}

	// The fake mints the token and stores its hash itself, exactly as *store.PG
	// does inside its claim transaction: that is the property the
	// "must not re-hash" assertion depends on.
	tok, err := NewDeviceToken()
	if err != nil {
		return "", "", err
	}
	row.consumed = true
	f.codes[codeHash] = row
	// Scope and UserID are stamped here because this is the ONLY construction site
	// for a device the fake hands out: a second one would silently produce an
	// empty scope, and an empty scope covers nothing, so the middleware would
	// 403 a device the test believes it just claimed. Both come from the row being
	// claimed — row.scope and row.userID — because that is the real claim's shape:
	// the code row is the only channel into the transaction, and a device inherits
	// the owner and the scope its own code carries. Reading the last insert instead
	// would cross two mints that carry different scopes.
	f.devices[HashToken(tok)] = Device{ID: "dev-1", Name: row.deviceName, Scope: row.scope, UserID: row.userID}
	f.mints = append(f.mints, tok)
	return "dev-1", tok, nil
}

func (f *fakePairingStore) DeviceByTokenHash(_ context.Context, tokenHash string) (string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.record("lookup")
	f.lookups = append(f.lookups, tokenHash)
	if f.lookupErr != nil {
		return "", "", f.lookupErr
	}
	d, ok := f.devices[tokenHash]
	if !ok {
		// Not found or revoked: the shape the real store uses, which the
		// service maps to ErrInvalidToken.
		return "", "", ErrInvalidToken
	}
	return d.ID, d.Name, nil
}

func (f *fakePairingStore) DeviceScopeByTokenHash(_ context.Context, tokenHash string) (string, string, string, string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.record("scope lookup")
	f.lookups = append(f.lookups, tokenHash)
	if f.lookupErr != nil {
		return "", "", "", "", f.lookupErr
	}
	d, ok := f.devices[tokenHash]
	if !ok {
		// The same not-found-or-revoked shape as DeviceByTokenHash: the real
		// store runs one query for both, so a revoked device is not returned
		// here either.
		return "", "", "", "", ErrInvalidToken
	}
	// UserID comes back with the rest of the row, because that is the shape the
	// real statement has: one SELECT, four columns. A device the fake built at
	// claim time carries the owner the mint recorded — which is "" for the
	// operator-run mint, the unowned case.
	return d.ID, d.Name, d.Scope, d.UserID, nil
}

func (f *fakePairingStore) RevokeDevice(_ context.Context, deviceID string) error {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.record("revoke")
	if f.revokeErr != nil {
		return f.revokeErr
	}
	// The append happens only on the success path, so a failed revoke records
	// nothing.
	f.revoked = append(f.revoked, deviceID)
	return nil
}

// record increments the per-method call counter. Callers hold mu; this must
// too, so it is a plain increment here and the locking contract is stated once,
// in one place, instead of being re-derived at every call site.
func (f *fakePairingStore) record(method string) {
	if f.calls == nil {
		f.calls = make(map[string]int)
	}
	f.calls[method]++
}

// newFakePairingStore builds a fake with its maps initialised.
func newFakePairingStore() *fakePairingStore {
	return &fakePairingStore{
		codes:   make(map[string]fakeCode),
		devices: make(map[string]Device),
		calls:   make(map[string]int),
	}
}

// discardWriter drops everything written to it. It exists so a test that only
// cares about behaviour can construct a logger without a log sink; the log
// assertions have their own buffer-based logger.
type discardWriter struct{}

func (discardWriter) Write(p []byte) (int, error) { return len(p), nil }

// TestFakePairingStoreCopiesEachCodesOwnScope is about the FAKE rather than the
// service, and it exists because a fake that read the scope off its most recent
// insert would pass every other test in the package while proving nothing.
//
// ClaimPairingCode is handed a code hash and not an index, so the only way the
// fake can answer "which scope did THIS code carry?" is a per-row field — and this
// is the test that fails if someone replaces it with the last insert. Two codes
// are minted with different scopes and claimed out of order, so an implementation
// that reads the last one writes the wrong value onto the first device.
func TestFakePairingStoreCopiesEachCodesOwnScope(t *testing.T) {
	f := newFakePairingStore()

	const firstHash, secondHash = "hash-first", "hash-second"
	expiry := time.Now().Add(time.Hour)
	if err := f.InsertPairingCode(context.Background(), "user-1", firstHash, "sync-laptop", ScopeSync, expiry); err != nil {
		t.Fatalf("InsertPairingCode() for the first code returned an error: %v", err)
	}
	if err := f.InsertPairingCode(context.Background(), "user-1", secondHash, "default-laptop", ScopeDevice, expiry); err != nil {
		t.Fatalf("InsertPairingCode() for the second code returned an error: %v", err)
	}

	// The SECOND code is minted last, so a claim that read the most recent insert
	// would stamp both devices with ScopeDevice.
	_, firstToken, err := f.ClaimPairingCode(context.Background(), firstHash)
	if err != nil {
		t.Fatalf("ClaimPairingCode() for the first code returned an error: %v", err)
	}
	device := f.devices[HashToken(firstToken)]
	if device.Scope != ScopeSync {
		t.Errorf("the first device's scope = %q, want %q: the fake must read the scope off the "+
			"ROW it is claiming rather than off the most recent insert, or two mints with "+
			"different scopes cross", device.Scope, ScopeSync)
	}
	if device.UserID != "user-1" {
		t.Errorf("the first device's user_id = %q, want %q", device.UserID, "user-1")
	}

	_, secondToken, err := f.ClaimPairingCode(context.Background(), secondHash)
	if err != nil {
		t.Fatalf("ClaimPairingCode() for the second code returned an error: %v", err)
	}
	if got := f.devices[HashToken(secondToken)].Scope; got != ScopeDevice {
		t.Errorf("the second device's scope = %q, want %q", got, ScopeDevice)
	}
}
