// The test doubles and the harness behind the eight /v1/sync routes.
//
// THE SEAM, and it is settings_fake_store_test.go's seam restated for this
// route: Deps.Sync is a server.SyncStore interface with exactly one
// implementation, the production *SyncService — so the arm a test drives is
// chosen by substituting the collaborator, and the store underneath it stays
// the real thing.
//
// ONE DIFFERENCE FROM THE SETTINGS DOUBLE, and it is forced by the collaborator
// rather than chosen: *SyncService has NO injectable surface — it holds
// *store.PG and nothing else, because the server never touches the plaintext —
// so there is no embedded real service to forward to and no arm the production
// code can drive from a unit test. A poolless *store.PG answers
// store.ErrDisabled from every sync statement, which is a failure arm and
// nothing else. This double therefore DECLARES every SyncStore method
// itself and consults injected function fields; a method whose field is nil
// answers a fixed zero value, which is a stated answer rather than a silent
// one — every case in handlers_sync_test.go sets the fields it depends on.
//
// The recording shape is settingsFakeService's: a slice of what the double was
// handed, appended per call, which is what a test asserts the handler passed —
// the owner ids the tenant assertions rest on, the byte bounds the clamp
// assertions rest on, and the record ids the by-id assertions rest on.
//
// Nothing here touches settingsFakeService or fakeDeviceReader, and adding a
// method to either would be a bug: their bodies deliberately fail loudly when
// a route that must not call them does.
package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/store"
)

// The sync fixtures. The tokens are the whole point of this file: a
// multi-owner verifier exists so devices of DIFFERENT users can be driven
// through one router, which is what the tenant assertion needs and what a
// one-device double cannot express.
const (
	// The four credentials. All of them carry the "lever_dev_" prefix so none
	// can be mistaken for a pairing code, and none is a real credential: they
	// are accepted by a double that lives only in this package's tests.
	syncTestTokenA       = "lever_dev_sync-test-device-a"
	syncTestTokenB       = "lever_dev_sync-test-device-b"
	syncTestTokenUnowned = "lever_dev_sync-test-device-unowned"
	// syncTestTokenSyncOnly is the credential that makes the widened /v1/sync*
	// entries OBSERVABLE. Every other fixture token carries auth.ScopeDevice, so
	// without this one a routeScopes entry could name only {auth.ScopeDevice} and
	// all the router-driven sync tests would still pass — the widening would be
	// invisible in both directions. It is the only fixture whose Scope is
	// auth.ScopeSync, and it exists so scope_widening_test.go can prove a device
	// holding the SECOND member is admitted by these eight leaves.
	syncTestTokenSyncOnly = "lever_dev_sync-test-device-sync-only"

	// The four device rows, deliberately DIFFERENT VALUES from the owner ids
	// below: a handler that passed the device id where the owner id belongs
	// would still be a non-empty string and would still look plausible.
	syncTestDeviceA       = "sync-test-device-a"
	syncTestDeviceB       = "sync-test-device-b"
	syncTestDeviceUnowned = "sync-test-device-unowned"
	// syncTestDeviceSyncOnly is the row syncTestTokenSyncOnly resolves to. Its
	// owner is syncTestUserA, so the tenant assertions the other fixtures drive
	// still have a real owner to check.
	syncTestDeviceSyncOnly = "sync-test-device-sync-only"

	// The two OWNERS. They are the values the store must receive.
	syncTestUserA = "user-sync-test-a"
	syncTestUserB = "user-sync-test-b"

	// The route paths. syncVaultKeyPath is declared in production code
	// (handlers_sync_vault_key.go) because the root-level path-scoped
	// middleware needs it at request time; the others stay here as test
	// fixtures.
	syncPushPath     = "/v1/sync/records"
	syncPullPath     = "/v1/sync/records"
	syncManifestPath = "/v1/sync/manifest"
	syncVaultPath    = "/v1/sync/vault"
	// The two snapshot route paths. The creation route is POST on the collection
	// path; the page route is GET on the member path with the snapshot id as the
	// {id} path parameter. Both stay here as test fixtures.
	syncSnapshotsPath    = "/v1/sync/snapshots"
	syncSnapshotPagePath = "/v1/sync/snapshots/"
)

// syncTestPayload is the record blob the fixtures move: opaque bytes with a
// distinctive prefix so a leak sweep or a manifest assertion has something to
// find. It is NOT sealed ciphertext — the server never seals or opens on this
// route — and it is not a secret.
var syncTestPayload = []byte{0x00, 0x0b, 's', 'y', 'n', 'c', 't', 'e', 's', 't', 0xff, 0xee}

// syncFakeStore is the injected SyncStore. Every method records what it was
// handed and answers from its function field; a nil field answers a fixed zero
// value, which is a stated answer (see the file header).
type syncFakeStore struct {
	// pushes records the user ids Push was asked for, in order.
	pushes []string
	// pushRecords records the records each Push was handed, in order.
	pushRecords [][]store.SyncRecordIn
	// pulls records the arguments each Pull was asked for, in order — the
	// clamp assertions read these.
	pulls []syncPullCall
	// sealedIDs records the record ids each SealedRecords was asked for.
	sealedIDs [][]string
	// manifests records the user ids Manifest was asked for.
	manifests []string
	// manifestTruncated is what the double's Manifest answers for truncated —
	// the flag a capped manifest read returns, which the handler must put on
	// the wire rather than recompute from len(rows).
	manifestTruncated bool
	// vaultPuts records the user id and wrapped key of each PutVaultKey.
	vaultPuts []syncVaultPutCall
	// vaultKeyBundleCalls records the user ids VaultKeyBundle was asked for,
	// in order — the tenant assertion on the key-delivery route reads these.
	vaultKeyBundleCalls []string
	// snapshotCreates records the user ids CreateSyncSnapshot was asked for,
	// in order — the tenant assertion on the creation route reads these.
	snapshotCreates []string
	// snapshotPages records one entry per ReadSyncSnapshotPage call: the owner,
	// the snapshot id and the exclusive ordinal cursor, in order — the
	// pagination and tenant assertions read these.
	snapshotPages []syncSnapshotPageCall

	// push, when non-nil, replaces Push's default answer.
	push func(userID string, records []store.SyncRecordIn) ([]store.SyncRecordOut, error)
	// pull, when non-nil, replaces Pull's default answer.
	pull func(userID string, afterVersion int64, maxBytes int64) ([]store.SyncRecordView, int64, bool, error)
	// sealed, when non-nil, replaces SealedRecords' default answer.
	sealed func(userID string, recordIDs []string) ([]store.SyncSealedRow, error)
	// manifest, when non-nil, replaces Manifest's default answer.
	manifest func(userID string) ([]store.SyncManifestRow, bool, error)
	// vaultKey, when non-nil, replaces VaultKey's default answer.
	vaultKey func(userID string) (store.VaultKeyRow, bool, error)
	// vaultKeyBundle, when non-nil, replaces VaultKeyBundle's default answer.
	vaultKeyBundle func(userID string) (store.VaultKeyBundle, bool, error)
	// putVaultKey, when non-nil, replaces PutVaultKey's default answer.
	putVaultKey func(userID, params string, version int16, salt, wrappedKey []byte) error
	// createSnapshot, when non-nil, replaces CreateSyncSnapshot's default
	// answer.
	createSnapshot func(userID string) (store.SyncSnapshotMeta, error)
	// readSnapshotPage, when non-nil, replaces ReadSyncSnapshotPage's default
	// answer.
	readSnapshotPage func(userID, snapshotID string, afterOrdinal int64) (store.SyncSnapshotPage, error)
}

// syncSnapshotPageCall is one recorded ReadSyncSnapshotPage's arguments.
type syncSnapshotPageCall struct {
	// userID is the owner the handler asked for.
	userID string
	// snapshotID is the snapshot handle the path named.
	snapshotID string
	// afterOrdinal is the exclusive ordinal cursor the handler passed.
	afterOrdinal int64
}

// syncPullCall is one recorded Pull's arguments.
type syncPullCall struct {
	// userID is the owner the handler asked for.
	userID string
	// afterVersion is the cursor the handler passed.
	afterVersion int64
	// maxBytes is the bound the handler passed — the CLAMPED one, which is
	// what TestPullClampsAnOverLargeLimitBytes asserts.
	maxBytes int64
}

// syncVaultPutCall is one recorded PutVaultKey.
type syncVaultPutCall struct {
	// userID is the owner the handler asked for.
	userID string
	// params is the stored kdf_params.
	params string
	// version is the stored KDF version — the one the handler defaulted, when the
	// body omitted the field.
	version int16
	// salt is the stored per-user salt, decoded from its base64 wire form. NOT a
	// secret (0007 section 11), so recording it here leaks nothing.
	salt []byte
	// wrappedKey is the stored wrapped key, decoded from its base64 wire form.
	wrappedKey []byte
}

// Push implements SyncStore.Push.
func (f *syncFakeStore) Push(ctx context.Context, userID string, records []store.SyncRecordIn) ([]store.SyncRecordOut, error) {
	f.pushes = append(f.pushes, userID)
	f.pushRecords = append(f.pushRecords, records)
	if f.push != nil {
		return f.push(userID, records)
	}
	return nil, nil
}

// Pull implements SyncStore.Pull.
func (f *syncFakeStore) Pull(ctx context.Context, userID string, afterVersion int64, maxBytes int64) ([]store.SyncRecordView, int64, bool, error) {
	f.pulls = append(f.pulls, syncPullCall{userID: userID, afterVersion: afterVersion, maxBytes: maxBytes})
	if f.pull != nil {
		return f.pull(userID, afterVersion, maxBytes)
	}
	return nil, afterVersion, false, nil
}

// SealedRecords implements SyncStore.SealedRecords.
func (f *syncFakeStore) SealedRecords(ctx context.Context, userID string, recordIDs []string) ([]store.SyncSealedRow, error) {
	f.sealedIDs = append(f.sealedIDs, recordIDs)
	if f.sealed != nil {
		return f.sealed(userID, recordIDs)
	}
	return nil, nil
}

// Manifest implements SyncStore.Manifest.
//
// THE TRUNCATED FLAG COMES FROM THE CASE, not from a length the case returned:
// the store's read over-reads one row past its cap, so a double that inferred the
// flag from len(rows) would be modelling the wrong contract and a handler that
// recomputed it would pass.
func (f *syncFakeStore) Manifest(ctx context.Context, userID string) ([]store.SyncManifestRow, bool, error) {
	f.manifests = append(f.manifests, userID)
	if f.manifest != nil {
		return f.manifest(userID)
	}
	return nil, f.manifestTruncated, nil
}

// VaultKey implements SyncStore.VaultKey.
//
// The double answers with DERIVATION INPUTS and never a wrapped key, because the
// interface it implements has no wrapped key to answer with — which is the
// interface's half of the route's contract, and the reason a test of this double
// cannot accidentally assert a leak.
func (f *syncFakeStore) VaultKey(ctx context.Context, userID string) (store.VaultKeyRow, bool, error) {
	if f.vaultKey != nil {
		return f.vaultKey(userID)
	}
	return store.VaultKeyRow{}, false, nil
}

// VaultKeyBundle implements SyncStore.VaultKeyBundle.
//
// This is the ONE method of the seven whose answer IS key material: the bundle
// carries the wrapped key and the salt together. The double records every
// owner it was asked about so a test can prove the handler passed the
// authenticated device's owner and never another owner or an empty one.
func (f *syncFakeStore) VaultKeyBundle(ctx context.Context, userID string) (store.VaultKeyBundle, bool, error) {
	f.vaultKeyBundleCalls = append(f.vaultKeyBundleCalls, userID)
	if f.vaultKeyBundle != nil {
		return f.vaultKeyBundle(userID)
	}
	return store.VaultKeyBundle{}, false, nil
}

// PutVaultKey implements SyncStore.PutVaultKey.
func (f *syncFakeStore) PutVaultKey(ctx context.Context, userID, params string, version int16, salt, wrappedKey []byte) error {
	f.vaultPuts = append(f.vaultPuts, syncVaultPutCall{
		userID:     userID,
		params:     params,
		version:    version,
		salt:       salt,
		wrappedKey: wrappedKey,
	})
	if f.putVaultKey != nil {
		return f.putVaultKey(userID, params, version, salt, wrappedKey)
	}
	return nil
}

// CreateSyncSnapshot implements SyncStore.CreateSyncSnapshot.
//
// The double's default answer is a stated one: an empty metadata row with no
// error, which is what a nil function field means everywhere in this file. A
// case that wants a real snapshot shape sets createSnapshot.
func (f *syncFakeStore) CreateSyncSnapshot(ctx context.Context, userID string) (store.SyncSnapshotMeta, error) {
	f.snapshotCreates = append(f.snapshotCreates, userID)
	if f.createSnapshot != nil {
		return f.createSnapshot(userID)
	}
	return store.SyncSnapshotMeta{}, nil
}

// ReadSyncSnapshotPage implements SyncStore.ReadSyncSnapshotPage.
//
// The double records the owner, the snapshot handle and the exclusive cursor
// on every call, so a test can prove the handler passed the authenticated
// device's owner and the path's snapshot id — never a body field or another
// tenant's handle. A nil function field answers an empty page, a stated
// answer rather than a silent one.
func (f *syncFakeStore) ReadSyncSnapshotPage(ctx context.Context, userID, snapshotID string, afterOrdinal int64) (store.SyncSnapshotPage, error) {
	f.snapshotPages = append(f.snapshotPages, syncSnapshotPageCall{
		userID: userID, snapshotID: snapshotID, afterOrdinal: afterOrdinal,
	})
	if f.readSnapshotPage != nil {
		return f.readSnapshotPage(userID, snapshotID, afterOrdinal)
	}
	return store.SyncSnapshotPage{}, nil
}

// syncVerifier is the injected auth.TokenVerifier, and IT ANSWERS FOUR DEVICES
// AND NOT ONE, on settingsVerifier's reasoning: devices_fake_store_test.go's
// one-device double cannot express "two devices of different users".
//
// EVERY Device CARRIES A SCOPE, and that field is load-bearing rather than
// decorative: RequireDeviceToken compares the route's requirement against
// Device.Scope, so a Device with an empty Scope answers 403 and no handler in
// this file would ever run.
//
// ⚠️ IT IS A SWITCH AND NOT A MAP, and the fourth case does not change that.
// devices_fake_store_test.go records the prohibition: "a map of tokens would be a
// second source of truth about which credentials exist". A switch keeps the
// credential list in one readable place next to the Device each one resolves to.
//
// The FOURTH case is the one that carries auth.ScopeSync, and it is here rather
// than in a dedicated verifier because it is the same credential surface: the
// first three answer devices holding lever:device and this one answers a device
// holding the vocabulary's second member, which is what makes the widened
// /v1/sync* entries observable from a router. scope_widening_test.go is the only
// reader of it.
func (*syncVerifier) VerifyDeviceToken(_ context.Context, token string) (auth.Device, error) {
	switch token {
	case syncTestTokenA:
		return auth.Device{ID: syncTestDeviceA, Name: "sync-test-a", Scope: auth.ScopeDevice, UserID: syncTestUserA}, nil
	case syncTestTokenB:
		return auth.Device{ID: syncTestDeviceB, Name: "sync-test-b", Scope: auth.ScopeDevice, UserID: syncTestUserB}, nil
	case syncTestTokenUnowned:
		return auth.Device{ID: syncTestDeviceUnowned, Name: "sync-test-unowned", Scope: auth.ScopeDevice}, nil
	case syncTestTokenSyncOnly:
		// The ONLY fixture credential whose Scope is not auth.ScopeDevice. A
		// device minted lever:sync ALONE: it passes the six /v1/sync* keys,
		// which name both members, and is refused on every other protected key,
		// which name one.
		return auth.Device{ID: syncTestDeviceSyncOnly, Name: "sync-test-sync-only", Scope: auth.ScopeSync, UserID: syncTestUserA}, nil
	default:
		return auth.Device{}, auth.ErrInvalidToken
	}
}

// syncVerifier authenticates the three fixture credentials. It captures
// nothing, so it is a value type.
type syncVerifier struct{}

// syncServer bundles the server under test with the double whose state a test
// asserts on.
type syncServer struct {
	// srv is the server under test.
	srv *Server
	// store is the injected collaborator, and its recorded fields are how a
	// test proves which owner the handler asked for and what it sent.
	store *syncFakeStore
}

// syncRouter builds the per-feature router over the REAL NewRouter shape the
// settings harness uses: testDeps() plus a wired Verifier and the injected
// SyncStore, through New — so every request runs the global middleware chain,
// the group's throttle and s.requireDeviceToken() before it reaches a handler.
//
// override, when non-nil, injects the function fields a case needs BEFORE the
// server is built, because Deps.Sync is set at construction and there is no
// seam to change afterwards.
func syncRouter(t *testing.T, syncStore SyncStore, _ string) (*Server, *syncFakeStore) {
	t.Helper()

	deps := testDeps()
	deps.Verifier = &syncVerifier{}
	deps.Sync = syncStore

	logger, _ := newTestLogger()
	srv, err := New(testConfig(), logger, deps)
	if err != nil {
		t.Fatalf("New() returned an error: %v", err)
	}
	fake, _ := syncStore.(*syncFakeStore)
	return srv, fake
}

// do drives one request through the REAL router. Every header and body is
// optional and empty means absent, on settingsServer.do's pattern.
func (d *syncServer) do(t *testing.T, method, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()

	req := httptest.NewRequest(method, path, strings.NewReader(body))
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	rec := httptest.NewRecorder()
	d.srv.Router().ServeHTTP(rec, req)
	return rec
}

// push is the POST spelling of do.
func (d *syncServer) push(t *testing.T, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	return d.do(t, http.MethodPost, syncPushPath, token, body)
}

// get is the GET spelling of do.
func (d *syncServer) get(t *testing.T, path, token, query string) *httptest.ResponseRecorder {
	t.Helper()
	return d.do(t, http.MethodGet, path+query, token, "")
}

// put is the PUT spelling of do.
func (d *syncServer) put(t *testing.T, path, token, body string) *httptest.ResponseRecorder {
	t.Helper()
	return d.do(t, http.MethodPut, path, token, body)
}

// TestSyncDeviceIDIsNotTheOwner is the fixture's own guard, on
// TestSettingsDeviceIDIsNotTheOwner's pattern: the device ids and the owner
// ids are deliberately different values, so a handler that passed the wrong
// one could not look plausible in a recording.
func TestSyncDeviceIDIsNotTheOwner(t *testing.T) {
	for _, id := range []string{syncTestDeviceA, syncTestDeviceB} {
		if id == syncTestUserA || id == syncTestUserB {
			t.Fatalf("the fixture's device id %q equals an owner id: the tenant assertion "+
				"would not be able to tell the two apart", id)
		}
	}
	if syncTestUserA == syncTestUserB {
		t.Fatal("the fixture's two owner ids are equal: the two-tenant assertions would " +
			"prove nothing")
	}
	for _, token := range []string{syncTestTokenA, syncTestTokenB} {
		if token == syncTestDeviceA || token == syncTestUserA {
			t.Fatalf("the fixture's credential %q equals an id it should not equal", token)
		}
	}
}

// fixedSyncTimestamp is the timestamp every fixture record carries, so a
// response assertion can pin it without depending on the clock.
var fixedSyncTimestamp = time.Date(2026, 12, 14, 9, 30, 0, 0, time.UTC)
