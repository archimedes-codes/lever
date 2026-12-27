// Package server — the total-sync collaborator: N sealed records per user, one
// monotonic version sequence per user, and one wrapped recovery key per user.
//
// WHY THIS FILE EXISTS AND WHAT ITS SIBLING IS. internal/server splits the same
// way everywhere else — routes.go registers, scope_resolver.go declares the
// table, handlers_<feature>.go answers — and settings_service.go is this file's
// precedent for the collaborator half: the collaborator is a type, the handlers
// are a type, and the two files change for different reasons. The sync handlers
// are split across handlers_sync.go and its vault-key siblings; this file holds
// the collaborator, its interface and its constructor, including the degrade
// order and the fixed response messages.
//
// THE SERVER NEVER TOUCHES THE PLAINTEXT, and that is the single fact this
// file exists to keep load-bearing. Unlike SettingsService — which pairs the
// store with a cipher precisely so a handler never holds a plaintext byte —
// SyncService holds *store.PG AND NOTHING ELSE, because there is nothing left
// to pair: the records on this route are sealed CLIENT-side (ADR 0007, the
// vault key the client derives), and the server's whole job is to move opaque
// bytes. Do NOT add a Seal or an Open call here. It would not compile against
// this route's contract even if it compiled against a key: the record payload
// is the client's blob and the server has no key, no password and no business
// deriving one. The absence of crypto in this file is the feature, not an
// omission — the same sentence store_sync.go's header says of the store.
package server

import (
	"context"

	"github.com/archimedes-codes/lever/internal/store"
)

// SyncStore is the collaborator the eight /v1/sync routes reach: the push, the
// keyset pull, the by-id sealed read, the manifest, the two vault-key
// reads and writes, the atomic bundle read that delivers the wrapped key
// and its KDF inputs to a paired device, and the two atomic-snapshot calls —
// the creation that seals one consistent corpus view and the bounded keyset
// page read that serves it to a Replace staging client.
//
// WHY THIS IS AN INTERFACE, and the reasoning is SettingsStore's verbatim in a
// different subject: Deps' other feature fields are concrete pointers "so the
// nil the handler tests for can only ever be a real nil", and that property is
// KEPT here — NewSyncService returns an untyped nil when pg == nil, so a
// deployment with no database holds a real nil in this field and the handlers'
// first statement answers 503. The typed-nil hazard NewSettingsService's doc
// names is unreachable through that constructor by construction.
//
// What the interface buys is the arms a real service cannot reach from a unit
// test: a TRUNCATED pull (the byte bound crossing mid-page), a store failure
// AFTER authentication (500, and never a 401 — a store outage must not blame
// the device), a MISSING vault key (has_vault_key false), a store holding a
// wrapped key that a GET must never return. Every one of those is a status or
// a body the plan names, and every one of them is unreachable over a poolless
// *store.PG, which answers store.ErrDisabled for all seven statements.
//
// THERE IS EXACTLY ONE IMPLEMENTATION, *SyncService, and it is the one the
// routes use. Do NOT add a second: the seam exists so a test can drive the
// arms above, not because a second production store is foreseeable.
//
// THE METHOD SIGNATURES NAME THE STORE'S TYPES (store.SyncRecordIn and
// friends) deliberately: the collaborator is a pass-through of the store's
// vocabulary, and a second set of near-identical server-side types would be a
// translation layer with no translator's job.
type SyncStore interface {
	// Push stores one push's records under an allocated version block and
	// returns each record's new version and timestamp, in the input's order.
	Push(ctx context.Context, userID string, records []store.SyncRecordIn) ([]store.SyncRecordOut, error)
	// Pull returns the records at versions strictly greater than afterVersion,
	// up to maxBytes of payload, with the cursor to resume from and whether
	// more is behind it.
	Pull(ctx context.Context, userID string, afterVersion int64, maxBytes int64) (records []store.SyncRecordView, nextCursor int64, truncated bool, err error)
	// SealedRecords returns the named records' whole stored blobs, nonce
	// included — the export read.
	SealedRecords(ctx context.Context, userID string, recordIDs []string) ([]store.SyncSealedRow, error)
	// Manifest returns the user's records' metadata and no payload at all, with
	// truncated reporting whether the store held rows this read did not carry.
	//
	// THE BOOL IS PART OF THE CONTRACT AND NOT A CONVENIENCE: the read is capped
	// (store's maxSyncManifestRows), so a caller that cannot tell "that is the
	// whole corpus" from "that is the first 5,000 records" would report a total
	// that is quietly wrong. The store over-reads one row past the cap, so the
	// flag comes from the query rather than from a length comparison.
	Manifest(ctx context.Context, userID string) (rows []store.SyncManifestRow, truncated bool, err error)
	// VaultKey returns the stored derivation inputs — kdf_params, kdf_version
	// and kdf_salt — and whether a wrapped-key row exists. found false is the
	// state a first vault-key write arrives in, not an error. The wrapped key is
	// NOT in the return type and must not be added: this is what
	// `GET /v1/sync/vault` answers from, and that route never delivers the key.
	VaultKey(ctx context.Context, userID string) (row store.VaultKeyRow, found bool, err error)
	// VaultKeyBundle returns the wrapped key AND all three derivation inputs
	// from ONE row version, plus whether a row exists. found false is a miss,
	// not an error. This is the ONE method of the interface whose answer IS key
	// material: it backs `GET /v1/sync/vault/key`, the device delivery route,
	// and it exists precisely so the wrap and the KDF inputs cannot come from
	// different row versions during a vault replacement.
	VaultKeyBundle(ctx context.Context, userID string) (bundle store.VaultKeyBundle, found bool, err error)
	// PutVaultKey stores the user's wrapped recovery key together with the three
	// derivation inputs that make it openable, replacing any existing row.
	PutVaultKey(ctx context.Context, userID, params string, version int16, salt, wrappedKey []byte) error
	// CreateSyncSnapshot seals one consistent view of the owner's whole synced
	// corpus into snapshot storage inside one REPEATABLE READ transaction,
	// replacing any prior snapshot, and returns its validation metadata. It
	// never touches vault-key material: the snapshot is sync_records only.
	CreateSyncSnapshot(ctx context.Context, userID string) (store.SyncSnapshotMeta, error)
	// ReadSyncSnapshotPage returns one bounded keyset page of a snapshot: the
	// metadata every page carries, the records at ordinals strictly greater
	// than afterOrdinal, the last returned ordinal and whether more remains.
	// An unknown, foreign or replaced snapshot id is store.ErrSnapshotNotFound,
	// one answer for all three cases.
	ReadSyncSnapshotPage(ctx context.Context, userID, snapshotID string, afterOrdinal int64) (store.SyncSnapshotPage, error)
}

// SyncService is the ONE implementation of SyncStore: the sync statements of
// internal/store/store_sync.go and its subject siblings, reached through the
// *store.PG it holds and nothing else.
//
// WHY IT IS STILL A CONCRETE STRUCT, on SettingsService's reasoning: the
// interface is on Deps.Sync, not here; this type is the production
// implementation and the only one that will ever exist, and making it an
// interface would cost a second type and buy nothing.
//
// WHY IT NAMES *store.PG DIRECTLY RATHER THAN A NARROWER INTERFACE:
// internal/server ALREADY imports internal/store, there is no second
// implementation to write, and the sync statements live on *store.PG rather
// than on the four-method store.Store interface — the same shape as 0002's
// rule the settings statements followed.
//
// IT HOLDS *store.PG AND NOTHING ELSE, and the reason is the one the file
// header states: the server never touches the plaintext. There is no cipher
// field here, and adding one would be adding a decrypt path to a route whose
// entire contract is that the server cannot read the records.
type SyncService struct {
	// pg is the store the sync statements run against. It is the ONLY
	// field, and the absence of a second field is the absence of crypto — see
	// the file header.
	pg *store.PG
}

// NewSyncService builds the collaborator over pg, or returns an untyped nil
// when pg is nil.
//
// IT RETURNS AN UNTYPED NIL, and that is the constructor's whole job: the nil
// the handler's first statement tests for can only ever be a REAL nil, never a
// typed nil — the hazard NewSettingsService's doc names and
// NewSettingsService's nil branch closes. cmd/lever's buildSyncService passes
// the *store.PG the type assertion produced, and a no-database deployment
// fails that assertion and never reaches this call at all, so the two nil
// causes (no database) collapse into one answer at one layer rather than
// being re-decided at two.
func NewSyncService(pg *store.PG) *SyncService {
	if pg == nil {
		return nil
	}
	return &SyncService{pg: pg}
}

// Push stores one push's records under an allocated version block.
//
// It is a pass-through to the store's UpsertSyncRecords, and the pass-through
// is the point: there is no canonicalisation to earn here (each record is an
// opaque blob the client already sealed — SettingsService's canonicalise step
// has nothing to canonicalise), no seal to apply, and no open on the way back.
func (s *SyncService) Push(ctx context.Context, userID string, records []store.SyncRecordIn) ([]store.SyncRecordOut, error) {
	return s.pg.UpsertSyncRecords(ctx, userID, records)
}

// Pull returns the keyset page: records at versions strictly greater than
// afterVersion, up to maxBytes of payload, with the resume cursor and the
// truncated flag.
//
// Pass-through to the store's SyncRecordsAfter; the byte-bound arithmetic
// lives in the store, because that is where the rows and their lengths are.
func (s *SyncService) Pull(ctx context.Context, userID string, afterVersion int64, maxBytes int64) (records []store.SyncRecordView, nextCursor int64, truncated bool, err error) {
	return s.pg.SyncRecordsAfter(ctx, userID, afterVersion, maxBytes)
}

// SealedRecords returns the named records' whole stored blobs, the export
// read.
//
// Pass-through to the store's SyncRecordsForIDs. The blobs leave the store
// with their leading 12-byte nonce intact (0007 section 10); no slicing
// happens here, because the server has no business reading the nonce either.
func (s *SyncService) SealedRecords(ctx context.Context, userID string, recordIDs []string) ([]store.SyncSealedRow, error) {
	return s.pg.SyncRecordsForIDs(ctx, userID, recordIDs)
}

// Manifest returns the user's records' metadata, and selects no payload
// column — the store's discipline, passed through unmodified.
//
// THE truncated FLAG IS PASSED THROUGH RATHER THAN RECOMPUTED, and recomputing it
// here would be the bug the store's over-read exists to avoid: a length compared
// against the cap cannot distinguish "exactly at the cap" from "past it".
func (s *SyncService) Manifest(ctx context.Context, userID string) ([]store.SyncManifestRow, bool, error) {
	rows, truncated, err := s.pg.ReadSyncManifest(ctx, userID)
	return rows, truncated, err
}

// VaultKey returns the user's derivation inputs and whether a wrapped-key row
// exists. found false is a miss and not an error, for the reason
// store.ReadUserSettings gives: it is the state a first vault-key write
// arrives in.
//
// THE RETURN TYPE IS store.VaultKeyRow AND IT HAS NO WRAPPED-KEY FIELD, which is
// the interface's half of the route's contract: the collaborator cannot return a
// key this method's only caller must never send, so the leak has to be added in
// two places to happen. Pass-through to the store's ReadVaultKey.
func (s *SyncService) VaultKey(ctx context.Context, userID string) (row store.VaultKeyRow, found bool, err error) {
	return s.pg.ReadVaultKey(ctx, userID)
}

// VaultKeyBundle returns the user's wrapped key and its three derivation inputs
// from one atomic read, and whether a row exists. found false is a miss and not
// an error, on the same convention as VaultKey.
//
// THIS IS THE ONE METHOD WHOSE ANSWER IS KEY MATERIAL, and that is the whole
// reason it exists as a separate method rather than a field on VaultKey: the
// metadata GET must never return the wrap, so the interface keeps the two
// concerns in separate methods and a caller cannot reach the key through the
// metadata path. Pass-through to the store's ReadVaultKeyBundle, which reads all
// four columns in one query so the wrap and the inputs cannot come from
// different row versions during a replacement.
func (s *SyncService) VaultKeyBundle(ctx context.Context, userID string) (bundle store.VaultKeyBundle, found bool, err error) {
	return s.pg.ReadVaultKeyBundle(ctx, userID)
}

// PutVaultKey stores the user's wrapped recovery key and its three derivation
// inputs, replacing any existing row.
//
// Pass-through to the store's WriteVaultKey. The wrapped key is a secret the
// server cannot open (0007 section 8); it is stored and forwarded, never
// logged, and never rendered in an error — the store's wraps already carry
// only the operation name, and this layer adds no line at all. The salt beside
// it is NOT a secret and is stored in the clear (0007 section 11), which is why
// the two travel through one call and are treated differently on the way OUT.
func (s *SyncService) PutVaultKey(ctx context.Context, userID, params string, version int16, salt, wrappedKey []byte) error {
	return s.pg.WriteVaultKey(ctx, userID, params, version, salt, wrappedKey)
}

// CreateSyncSnapshot seals the owner's whole visible corpus into one consistent
// snapshot and returns its validation metadata.
//
// Pass-through to the store's CreateSyncSnapshot, which runs the copy inside
// one pgx REPEATABLE READ transaction: the counter read and the record copy
// share one MVCC view, and the commit happens before the caller writes any
// HTTP response. The server never touches the payload bytes beyond moving
// them — the digest is computed in the store over the canonical stream, and
// this layer adds no line of its own.
func (s *SyncService) CreateSyncSnapshot(ctx context.Context, userID string) (store.SyncSnapshotMeta, error) {
	return s.pg.CreateSyncSnapshot(ctx, userID)
}

// ReadSyncSnapshotPage returns one bounded keyset page of a snapshot: the
// metadata every page carries plus the records strictly past the cursor.
//
// Pass-through to the store's ReadSyncSnapshotPage. The byte and row bounds
// live in the store, because that is where the rows and their lengths are;
// this layer renders nothing and computes no cursor arithmetic. An unknown,
// foreign or replaced snapshot id arrives as store.ErrSnapshotNotFound — one
// answer, so the handler cannot be used to enumerate another tenant's
// snapshots.
func (s *SyncService) ReadSyncSnapshotPage(ctx context.Context, userID, snapshotID string, afterOrdinal int64) (store.SyncSnapshotPage, error) {
	return s.pg.ReadSyncSnapshotPage(ctx, userID, snapshotID, afterOrdinal)
}
