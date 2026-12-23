// The total-sync VAULT-KEY store: one wrapped recovery key per user, and the
// three columns a client needs to derive the key the wrap used.
//
// WHY THIS IS A FILE OF ITS OWN, cut out of store_sync.go in the same commit
// that grew it. store_sync.go reached 683 lines when the browser's decrypt path
// was found to need the salt and the KDF version, and AGENTS.md's rule is that a
// file crossed past ~600 is split in the commit that grows it rather than left
// for a later card. The seam is a SUBJECT seam and not a line count: the record
// table and its version sequence are one subject (a push allocates, a pull reads
// keyset), and "the wrapped recovery key plus the derivation inputs beside it"
// is another — a different table, a different reader (a human's browser rather
// than a device's pull), a different secrecy story, and three statements instead
// of six. Each half now reads in one pass, which is the test AGENTS.md actually
// applies.
//
// THE FILE'S OWN SUBJECT, and the fact every statement in it turns on: a wrapped
// key is USELESS WITHOUT ITS DERIVATION INPUTS. PBKDF2-HMAC-SHA256 takes a
// password, a salt and a round count, so a client holding only `wrapped_key` can
// derive any number of keys and has no way to know which one to try. The three
// columns beside it — `kdf_params` (which carries the round count as JSON),
// `kdf_version` and `kdf_salt` — are what make the wrap openable anywhere
// besides the machine that wrapped it. 0007_total_sync.sql section 11 is the
// schema's half of that argument and section 8 is the half about which KDF
// produced a row; ADR 0007's Consequences records the salt's non-secrecy.
//
// THE SALT IS NOT A SECRET AND IT IS RETURNED ON PURPOSE, which is the one thing
// a reader of this file could most plausibly get wrong in the security-wardening
// direction. `kdf_salt` is public by design: an attacker who has the wrapped key
// already has the salt, withholding it authenticates nothing, and the only thing
// it would cost is the ability to derive the key anywhere but the device that
// holds it. It is stored in the clear, returned by `GET /v1/sync/vault`, and
// handed to the human's own browser — and it is NOT a pepper, so nothing in lever
// rests on its secrecy. Treating it as a secret would mean rotating it, and
// rotating a salt ORPHANS every key derived with the old one, which under this
// schema means the corpus.
//
// THE WRAPPED KEY IS THE ONE COLUMN THAT LEAVES THIS TABLE RARELY, and the
// discipline is asymmetric on purpose: `ReadVaultKey` selects the DERIVATION
// INPUTS and not the key, because `GET /v1/sync/vault` answers params, version,
// salt and has_vault_key and must NEVER answer the key — 0007 section 8's trade
// is that the server holds something it cannot open, and a route that delivered
// it would widen that trade silently. TestVaultGetNeverReturnsTheWrappedKey is
// the response-side pin and selectVaultKeySQL is the statement-side one. The key
// leaves the table only through a path that explicitly asks for it.
//
// THE OWNERSHIP PREDICATE IS IN ALL FOUR STATEMENTS, on revokeOwnedDeviceSQL's rule
// store_sync.go's header states: it lives in the SQL rather than in a Go check
// the next caller can forget. `user_id` is the primary key here, so
// `WHERE user_id = $1` addresses at most the caller's one row.
//
// NO SALT, PARAMS OR WRAPPED-KEY BYTE APPEARS IN ANY ERROR'S TEXT. The store's
// wraps carry the operation name only, and per 0007 section 8 that is stronger
// discipline on this file than on the settings one: `wrapped_key` unlocks the
// user's corpus for anyone presenting a valid device credential, so a pgx error
// shape that echoed a bound parameter would put recovery-key material in the
// journal.
//
// ENCRYPTION IS NOT IN THIS FILE, on store_sync.go's rule and store_settings.go's
// before it: the store stores and returns BYTES and never imports internal/sync.
// The salt and the KDF parameters are DERIVATION INPUTS and internal/sync is the
// package that derives — DeriveVaultKey takes them as arguments — so nothing here
// checks that a salt is 16 bytes, that kdf_params parses, or that a version is
// one of a set. The round count lives INSIDE kdf_params as JSON rather than in a
// fourth column, which is why this package has no iterations field to validate:
// it moves the JSON verbatim and the browser reads the number out of it.
//
// EVERY METHOD RETURNS ErrDisabled WHEN p.pool == nil, the precedent being
// ReadUserSettings at internal/store/store_settings.go:227-229.

package store

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
)

// VaultKeyRow is everything a client needs to derive a vault key from a stored
// wrapped key, and NOT the wrapped key itself.
//
// THE FOUR FIELDS ARE THE THREE DERIVATION INPUTS PLUS THE EXISTENCE QUESTION.
// KDFParams carries the PBKDF2 round count as JSON (`{"iterations":600000}` in
// v1 — internal/sync's KeyParams), KDFVersion says which KDF produced the row,
// and KDFSalt is the per-user salt. A client that had any two of the three could
// not derive anything: PBKDF2 answers a key for every (password, salt, count)
// triple, so a missing input is indistinguishable from a wrong password — one
// failure, no diagnostic.
//
// THERE IS NO WRAPPED-KEY FIELD AND THE ABSENCE IS THE FILE'S CONTRACT rather
// than an oversight: this is what `GET /v1/sync/vault` answers from, and that
// response carries derivation inputs and has_vault_key and never the key
// (0007 section 8). Adding a field here would make it reachable from a route
// whose whole job is not to deliver it.
type VaultKeyRow struct {
	// KDFParams is the row's `kdf_params` JSON VERBATIM. The store never parses
	// it: the shape a KDF's parameter set takes is that KDF's decision, and a
	// server that validated it would be refusing a v2 row for not matching a v1
	// grammar — the exact coexistence `kdf_params` exists to allow.
	KDFParams string
	// KDFVersion is which KDF generation produced the row: 1 is PBKDF2-HMAC-
	// SHA256, and a v2 KDF writes 2. A client reads it to decide whether it can
	// derive from this row AT ALL, before it looks inside KDFParams — which is
	// why the version is a column and not a key inside the JSON it would have to
	// parse to find (0007 section 11).
	KDFVersion int16
	// KDFSalt is the per-user salt the key is derived from. NOT A SECRET: it is
	// public by design, stored in the clear so any device or browser of the user
	// can derive the same key, and it is safe to render, log and return. See the
	// file header for why treating it as a secret is worse than returning it.
	KDFSalt []byte
}

// VaultKeyBundle is a wrapped vault key together with all three derivation
// inputs, read from ONE row version in ONE query.
//
// THIS TYPE IS THE DEVICE'S COUNTERPART TO VaultKeyRow, and the two are
// deliberately separate: VaultKeyRow is what `GET /v1/sync/vault` answers from
// and must NEVER carry a wrapped key (0007 section 8, pinned by
// TestVaultKeyRowHasNoWrappedKeyField), while a native device that restores a
// vault key on a second device or after a restart needs the wrap AND the inputs
// that open it. Combining them would put key material one field away from the
// metadata-only route; keeping them apart keeps each route's contract in its own
// type.
//
// THE FOUR FIELDS TRAVEL TOGETHER BECAUSE A PARTIAL BUNDLE IS UNOPENABLE, and
// that is why the read is one atomic query rather than ReadVaultKey plus
// ReadWrappedVaultKey: two queries could observe different row versions during
// a replacement, returning the new key beside the old salt. A single statement
// over the primary key cannot.
//
// THE SALT IS NOT A SECRET (see the file header): it is returned on purpose so
// the device can derive the key. The wrapped key is the one value whose
// disclosure matters, and it leaves the table only through reads that ask for
// it by name — this one and ReadWrappedVaultKey.
type VaultKeyBundle struct {
	// KDFParams is the row's `kdf_params` JSON VERBATIM, the same field
	// VaultKeyRow carries. The store never parses it.
	KDFParams string
	// KDFVersion is which KDF generation produced the row, the same field
	// VaultKeyRow carries.
	KDFVersion int16
	// KDFSalt is the per-user salt the key is derived from. NOT A SECRET: public
	// by design, and the device needs it to derive the key.
	KDFSalt []byte
	// WrappedKey is the password-wrapped random vault key. It unlocks the user's
	// corpus for anyone presenting a valid device credential, which is why no
	// error in this file ever names its bytes.
	WrappedKey []byte
}

// ReadVaultKey returns the user's derivation inputs and whether the row exists
// at all.
//
// FOUND IS FALSE WHEN THE USER HAS NEVER STORED A VAULT KEY, AND THAT IS NOT AN
// ERROR: it is the state a first vault-key write arrives in, the same shape
// ReadUserSettings' miss is. The bool is what distinguishes "no row" from "a
// row", and it has to be a value rather than a sentinel or a nil check, because
// the consuming package may import neither pgx's ErrNoRows nor a store sentinel.
//
// IT SELECTS THE DERIVATION INPUTS AND NOT THE WRAPPED KEY, and both halves of
// that absence matter: the key is not selected because `GET /v1/sync/vault` must
// never answer with it (0007 section 8, pinned by
// TestVaultGetNeverReturnsTheWrappedKey), and the three inputs ARE selected
// because a browser cannot derive a key without them — the seam this read
// exists for is the human's own browser, not a device's pull.
//
// A ZERO VaultKeyRow WITH found true IS NOT POSSIBLE: all three columns are NOT
// NULL, so a row either carries all three or does not exist.
//
// Returns ErrDisabled when no pool exists. No salt byte and no params byte is
// named in any error's text.
func (p *PG) ReadVaultKey(ctx context.Context, userID string) (row VaultKeyRow, found bool, err error) {
	if p.pool == nil {
		return VaultKeyRow{}, false, fmt.Errorf("store: read vault key: %w", ErrDisabled)
	}

	err = p.pool.QueryRow(ctx, selectVaultKeySQL, userID).Scan(
		&row.KDFParams, &row.KDFVersion, &row.KDFSalt)
	if errors.Is(err, pgx.ErrNoRows) {
		return VaultKeyRow{}, false, nil
	}
	if err != nil {
		return VaultKeyRow{}, false, fmt.Errorf("store: read vault key: %w", err)
	}
	return row, true, nil
}

// ReadWrappedVaultKey returns the user's wrapped recovery key and whether the
// row exists at all.
//
// THIS READ IS THE EXPLICIT KEY-LEAVING PATH, and it is deliberately separate
// from ReadVaultKey: the metadata read serves `GET /v1/sync/vault`, which must
// never answer with the key (0007 section 8), while browser unlock needs the
// same row's wrapped_key bytes to derive and open the key. Selecting only
// wrapped_key keeps that need from widening the metadata-only contract.
//
// FOUND IS FALSE WHEN THE USER HAS NEVER STORED A VAULT KEY, AND THAT IS NOT AN
// ERROR: it is the same miss shape as ReadVaultKey and ReadUserSettings. The
// bool distinguishes "no row" from "a row" without exposing pgx.ErrNoRows to
// the caller.
//
// THE OWNERSHIP PREDICATE IS `WHERE user_id = $1` ON THE PRIMARY KEY, so the
// statement addresses at most the caller's one row. No salt, params or
// wrapped-key byte is named in any error's text; the wraps carry the operation
// name only.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) ReadWrappedVaultKey(ctx context.Context, userID string) (wrappedKey []byte, found bool, err error) {
	if p.pool == nil {
		return nil, false, fmt.Errorf("store: read wrapped vault key: %w", ErrDisabled)
	}

	err = p.pool.QueryRow(ctx, selectWrappedVaultKeySQL, userID).Scan(&wrappedKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("store: read wrapped vault key: %w", err)
	}
	return wrappedKey, true, nil
}

// ReadVaultKeyBundle returns the user's wrapped recovery key together with all
// three derivation inputs, from ONE row version, and whether the row exists at
// all.
//
// THIS IS THE DEVICE'S READ, and it is deliberately a third path rather than a
// combination of ReadVaultKey and ReadWrappedVaultKey: the metadata read serves
// `GET /v1/sync/vault`, which must never answer with the key (0007 section 8),
// and the wrapped-only read serves the browser's unlock. A native device that
// restores its vault key on a second device or after a restart needs the wrap
// AND the inputs in one response — and two separate queries could observe
// different row versions during a replacement, returning the new key beside the
// old salt. One statement over the primary key cannot.
//
// FOUND IS FALSE WHEN THE USER HAS NEVER STORED A VAULT KEY, AND THAT IS NOT AN
// ERROR: it is the same miss shape as ReadVaultKey and ReadUserSettings. The
// bool is a value rather than a sentinel or a nil check, because the consuming
// package may import neither pgx's ErrNoRows nor a store sentinel — and because
// the route answers a miss with 200 and has_vault_key:false, not a 404.
//
// THE OWNERSHIP PREDICATE IS `WHERE user_id = $1` ON THE PRIMARY KEY, so the
// statement addresses at most the caller's one row. No salt, params or
// wrapped-key byte is named in any error's text; the wraps carry the operation
// name only.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) ReadVaultKeyBundle(
	ctx context.Context,
	userID string,
) (bundle VaultKeyBundle, found bool, err error) {
	if p.pool == nil {
		return VaultKeyBundle{}, false, fmt.Errorf("store: read vault key bundle: %w", ErrDisabled)
	}

	err = p.pool.QueryRow(ctx, selectVaultKeyBundleSQL, userID).Scan(
		&bundle.KDFParams, &bundle.KDFVersion, &bundle.KDFSalt, &bundle.WrappedKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return VaultKeyBundle{}, false, nil
	}
	if err != nil {
		return VaultKeyBundle{}, false, fmt.Errorf("store: read vault key bundle: %w", err)
	}
	return bundle, true, nil
}

// WriteVaultKey stores the user's wrapped recovery key together with the three
// derivation inputs that make it openable, replacing any row the user already had.
//
// ALL FOUR VALUES ARE WRITTEN AS ONE ROW OR NOT AT ALL, and that is the property
// this signature exists to protect: a salt without its params, or params without
// the salt they were measured with, is a row whose key cannot be derived, and the
// failure would surface in a browser as "wrong password". There is no partial
// write to get wrong because there is no second statement.
//
// IT IS AN UPSERT FOR THE SAME SHAPE upsertUserSQL argues: one row per user, and
// a second write is a replacement, not a conflict. The DO UPDATE arm returns the
// row instead of yielding nothing, which is what keeps this a QueryRow-with-
// RETURNING rather than an Exec whose zero-row result the caller would have to
// interpret.
//
// NOTHING IS VALIDATED HERE, and that is not carelessness: the store may not
// import internal/sync, so a salt length, a params grammar and a version set are
// all internal/sync's and the wire's to decide. What the store guarantees is that
// the four values travel together and that the row is the caller's.
//
// THE WRAPPED KEY IS NOT NAMED IN ANY ERROR'S TEXT, and the reason is stronger
// than the settings discipline's: per 0007 section 8 this byte unlocks the
// user's corpus for anyone who can present a valid device credential, so a
// pgx error shape that echoed the bound parameter would put recovery-key
// material in the journal. The wrap carries the operation name only.
//
// Returns ErrDisabled when no pool exists.
func (p *PG) WriteVaultKey(ctx context.Context, userID, kdfParams string, kdfVersion int16, kdfSalt, wrappedKey []byte) error {
	if p.pool == nil {
		return fmt.Errorf("store: write vault key: %w", ErrDisabled)
	}

	var dummy int64
	// The RETURNING clause exists so the statement CANNOT "miss": one row comes
	// back on both arms, which is what upsertUserSQL's doc says DO NOTHING +
	// RETURNING would not give.
	err := p.pool.QueryRow(ctx, upsertVaultKeySQL,
		userID, kdfParams, kdfVersion, kdfSalt, wrappedKey).Scan(&dummy)
	if err != nil {
		return fmt.Errorf("store: write vault key: %w", err)
	}
	return nil
}

// selectVaultKeySQL reads the three derivation inputs and NOT the wrapped key.
//
// THE WRAPPED KEY'S ABSENCE IS THE STATEMENT'S DISCIPLINE, and it is the same
// shape as selectSyncManifestSQL's: the projection is the route's contract, so a
// column the route must not answer with is not selected rather than selected and
// filtered out in Go. `GET /v1/sync/vault` answers kdf_params, kdf_version,
// kdf_salt and has_vault_key; the key leaves the table only through a path that
// asks for it by name. See ReadVaultKey for the 0007 section 8 argument.
//
// THE ORDER IS PARAMS, VERSION, SALT — the derivation inputs in the order a
// client reads them (which KDF, then its parameters, then the salt) — and
// ReadVaultKey's scan targets follow it.
//
// THE OWNERSHIP PREDICATE IS THE PRIMARY KEY: user_id is the key, so the
// statement addresses at most the caller's one row.
const selectVaultKeySQL = `SELECT kdf_params, kdf_version, kdf_salt
     FROM sync_vault_keys
     WHERE user_id = $1`

// selectWrappedVaultKeySQL reads ONLY the wrapped key for the row owned by
// userID.
//
// THIS IS THE EXPLICIT COUNTERPART TO selectVaultKeySQL's no-key projection:
// browser unlock asks for the key by name, while the metadata read and the
// `GET /v1/sync/vault` response continue to exclude it. The statement selects
// no derivation input, because this read returns the key alone and the caller
// that needs the inputs uses ReadVaultKey.
//
// THE OWNERSHIP PREDICATE IS THE PRIMARY KEY: user_id is the key, so the
// statement addresses at most the caller's one row.
const selectWrappedVaultKeySQL = `SELECT wrapped_key
     FROM sync_vault_keys
     WHERE user_id = $1`

// selectVaultKeyBundleSQL reads the wrapped key AND all three derivation inputs
// for the row owned by userID, in ONE statement.
//
// THIS IS THE DEVICE'S STATEMENT, the explicit counterpart to both
// selectVaultKeySQL's no-key projection and selectWrappedVaultKeySQL's
// key-only projection: a native device restoring its vault key needs the wrap
// and the inputs together, and reading them in one query guarantees they come
// from the same row version even while another write replaces the row.
//
// THE PROJECTION ORDER IS PARAMS, VERSION, SALT, KEY — the scan order
// ReadVaultKeyBundle uses — and the ownership predicate is the primary key:
// user_id is the key, so the statement addresses at most the caller's one row.
const selectVaultKeyBundleSQL = `SELECT kdf_params, kdf_version, kdf_salt, wrapped_key
     FROM sync_vault_keys
     WHERE user_id = $1`

// upsertVaultKeySQL stores the wrapped key and its derivation inputs, replacing
// the user's existing row.
//
// IT IS AN UPSERT for the shape upsertUserSQL argues: one row per user, and a
// second write is a replacement rather than a conflict. The DO UPDATE arm
// RETURNS the row (a constant, here) so the statement cannot "miss" — which is
// the failure `ON CONFLICT DO NOTHING` + RETURNING would produce, the exact
// shape upsertUserSQL's doc refuses.
//
// THE DO UPDATE ARM NAMES ALL THREE DERIVATION COLUMNS AS WELL AS THE KEY, and
// omitting one would leave a row whose params described the PREVIOUS wrap while
// its salt and key came from the new one — an unopenable row that reports no
// error anywhere. The four columns move together or the write is incomplete.
//
// THE OWNERSHIP PREDICATE IS THE PRIMARY KEY: user_id is $1 in the column
// list, the conflict target and the DO UPDATE's scope, on
// revokeOwnedDeviceSQL's rule — a wrapped key for the wrong tenant would
// unlock that tenant's corpus for this one.
//
// created_at is now() on the create arm and NOT touched on the DO UPDATE arm:
// it records when the row FIRST appeared, which is a fact about the user's
// first vault-key write, not about the latest replacement.
const upsertVaultKeySQL = `INSERT INTO sync_vault_keys (user_id, kdf_params, kdf_version, kdf_salt, wrapped_key, created_at)
     VALUES ($1, $2, $3, $4, $5, now())
   ON CONFLICT (user_id) DO UPDATE
      SET kdf_params  = EXCLUDED.kdf_params,
          kdf_version = EXCLUDED.kdf_version,
          kdf_salt    = EXCLUDED.kdf_salt,
          wrapped_key = EXCLUDED.wrapped_key
     RETURNING 1`
