// The pairing persistence: the four methods *PG implements to satisfy
// auth.PairingStore, and the claim transaction that makes a code single-use.
//
// *PG satisfies auth.PairingStore STRUCTURALLY. There is no import of
// internal/auth here and must never be one: auth's surface is net/http, crypto
// and encoding, and dragging it into the persistence layer would invert the
// dependency rule in ARCHITECTURE.md. The seam works because of one signature —
// auth.PairingStore.DeviceByTokenHash returns (id, name string, err error)
// rather than an auth.Device, so every method names only string, time.Time and
// error, types both packages already have. If that method ever grows an auth
// type again, this file stops compiling and the answer is to change the
// interface, not to add the import.
//
// Nothing here hashes an incoming credential. auth.HashToken is the one hash
// lever uses and it is pinned by TestHashToken — changing it or forking it locks
// out every deployed device. Every hash that ARRIVES here is already a hash.
//
// THE ONE INVARIANT THIS FILE MUST NOT BREAK, because nothing else in the tree
// can catch its violation: the token claimPairingCode mints is hashed EXACTLY
// ONCE, here, and auth.PairingService.ClaimPairingCode must pass the returned
// plaintext straight through WITHOUT calling auth.HashToken on it. A double hash
// stores sha256(sha256(token)) while returning `token`, so every device would
// fail VerifyDeviceToken forever after — permanently, with no migration that
// could repair it.
//
// What bounds it is TestHashShapeIsSHA256Hex, which pins hashToken against
// published SHA-256 vectors for FIXED inputs (a property of SHA-256, not of
// auth), plus TestStoredTokenHashIsSHA256HexOfTheReturnedToken, which asserts
// the stored devices.token_hash is 64-char lowercase hex and consistent with the
// lookup path. Neither one computes an expected value by calling hashToken on
// the value it is checking.
//
// What is NOT bounded here, stated plainly so it is not read as covered: no test
// in this package can assert hashToken(x) == auth.HashToken(x), because that
// needs both packages in one binary and this package may not import auth.

package store

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// deviceTokenPrefix marks a long-lived device token. It is this package's own
// copy of auth.TokenPrefix, for the same reason hashToken is: internal/auth is
// unreachable from here. It is cosmetic — a leaked secret is meant to be
// self-identifying in a log — so the two copies drifting costs nothing, unlike
// hashToken.
const deviceTokenPrefix = "lever_dev_"

// tokenRandomBytes is the entropy behind every minted device token. 32 bytes is
// 256 bits, so a token is unguessable by enumeration and needs no rate limit to
// be safe against guessing.
const tokenRandomBytes = 32

// claimSQL is the conditional stamp that IS the claim. Zero rows affected is the
// loss signal, not an error: PostgreSQL re-evaluates this WHERE clause against
// the newest committed tuple version (EvalPlanQual), so two concurrent claims of
// one code cannot both succeed. "UPDATE … is not considered an error" when count
// is 0 — research F3, quoting sql-update.
//
// It carries no RETURNING clause. pgx's Exec throws result rows away and the
// zero-row result IS the signal the claim branches on, so the winner's device
// name and owner come back through claimedCodeSQL instead — see the comment at
// that call site.
const claimSQL = `UPDATE pairing_codes
     SET consumed_at = now()
   WHERE code_hash = $1
     AND consumed_at IS NULL
     AND expires_at  > now()`

// claimedCodeSQL re-reads the row the winning claim just stamped, to pick up the
// device name the new device inherits and the owner it copies across. Read
// INSIDE the transaction, so it sees this claim's own uncommitted stamp.
const claimedCodeSQL = `SELECT device_name, COALESCE(user_id, '') FROM pairing_codes WHERE code_hash = $1`

// deviceSQL creates the device the claim earned. The id is generated IN the
// transaction, not in Go: gen_random_uuid()::text is core since PG 13, ::text
// sidesteps pgx's uuid scan target, and a rolled-back claim leaves no orphan id.
// created_at is DEFAULT now() (0001_init.sql:30), so it is deliberately absent
// here.
//
// user_id is $2, copied from the claim's RETURNING user_id, and it may be NULL —
// toNullableText maps "" to nil. token_hash is $3, the EXACTLY-ONCE hash of the
// token minted in this transaction; see the file header's invariant.
//
// THE PLACEHOLDERS ARE $1..$3, NOT $2..$4, AND THAT IS NOT A TYPO. PostgreSQL
// RENUMBERS the parameters of a statement, and a parameter with no expression to
// infer its type from stays untyped: a statement whose lowest placeholder is $2
// has a parameter-less $1 in its renumbered form, so `$2, $3, $4` binds as an
// untyped parameter and the INSERT fails with SQLSTATE 42P18, "could not determine
// data type of parameter". The gen_random_uuid()::text expression occupies the
// first slot, so the first BOUND parameter is $1. Numbering from the first bound
// parameter is what works; a reader who "fixes" this to line up with the claim
// UPDATE's $1 will break it, and will break it only against a real database.
const deviceSQL = `INSERT INTO devices (id, name, user_id, token_hash)
     VALUES (gen_random_uuid()::text, $1, $2, $3)
   RETURNING id`

// claimStateSQL labels a failed claim. READ ONLY, and it runs INSIDE the
// transaction — after a rollback the stamp is gone, and under read-committed a
// concurrent claimer may have consumed the row in between, so reading inside the
// tx keeps the label consistent with the state the failed UPDATE actually saw.
const claimStateSQL = `SELECT consumed_at, expires_at FROM pairing_codes WHERE code_hash = $1`

// revokeSQL stamps a device revoked. Zero rows means either that the device does
// not exist or that it was already revoked; both are reported as "nothing
// changed" rather than distinguished, because the token is dead either way.
const revokeSQL = `UPDATE devices SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`

// deviceSQLName is the active-device lookup. It carries `revoked_at IS NULL` —
// see DeviceByTokenHash's doc comment for why the revoked filter belongs in the
// query and not in the caller. This is the shape devices_active_token_idx
// (0001_init.sql:39-41) was built for.
const deviceSQLName = `SELECT id, name FROM devices WHERE token_hash = $1 AND revoked_at IS NULL`

// touchLastUsedSQL stamps last_used_at, and its WHERE clause IS the throttle: the
// stamp is written on first use and then at most once per window. On most
// requests it matches zero rows and writes nothing at all — no dead tuple, no
// WAL. That is the whole of what the throttle buys, and it is worth stating
// exactly, because research F6's table does NOT carry the shape this ships: its
// 2.4x row is the throttled touch on an INDEXED column, and the throttled-and-
// UNINDEXED touch is a variant F6 never measured (its unindexed, unthrottled row
// is 8.3x). The throttle removes the writes; it does not remove the index cost,
// and it does not relieve pool pressure — a throttled UPDATE still acquires a
// connection and still round-trips, so it does not bound auth-path latency under
// contention. Card tsk_8dbd90b1 owns query deadlines and inherits that.
//
// revoked_at IS NULL is here so a revoked device cannot advance its own stamp, and
// last_used_at <= now() - $2 is the debounce rather than a policy: nothing reads
// the value to decide anything.
//
// now() is the DATABASE clock on both sides of the comparison, so the app clock
// and the DB clock cannot disagree about what "one window ago" means — the same
// reason claimSQL's expiry predicate uses it. $2::interval carries the window as
// a PARAMETER rather than a literal so the debounce is tunable from Go without a
// second statement, and the explicit cast is what lets PostgreSQL infer the
// parameter's type. Verified against PostgreSQL 16: a Go time.Duration binds
// correctly, and so does a string such as "1 minute".
//
// $1 is the device ID, numbered from the first BOUND parameter for the reason
// deviceSQL's placeholder comment records. The token hash is never passed here,
// so the statement has no credential to leak.
const touchLastUsedSQL = `UPDATE devices SET last_used_at = now()
     WHERE id = $1
       AND revoked_at IS NULL
       AND (last_used_at IS NULL OR last_used_at <= now() - $2::interval)`

// lastUsedThrottle is how often one device's last_used_at may advance. One minute is
// the shape CAPEv2 ships and GitLab's activity lease uses; OpenHands debounces at
// 5 s and AWS buckets at 15 min, and nobody in the survey stores sub-minute
// precision, because the field is read as an approximation.
//
// A CONSTANT, not a setting: nothing branches on the timestamp, so a knob would
// buy configurability for a value no decision reads, at the cost of a LEVER_
// variable's eight registration points. TestLastUsedThrottleWindowIsAWindow
// bounds it; do not shorten it to make a test faster, which would exercise a
// different constant than the one that ships.
const lastUsedThrottle = time.Minute

// InsertPairingCode stores a pre-hashed pairing code, the user it was minted
// for, the device name it will create and its expiry.
//
// ARGUMENT ORDER IS BINDING: (ctx, userID, codeHash, deviceName string,
// expiresAt time.Time). userID is FIRST, per the contract auth's PairingStore
// interface publishes. Every parameter after ctx is a string, so a reordering
// here would NOT fail to compile — the mint caller (auth.PairingService.
// MintPairingCode) passes positionally, and userID would silently receive the
// code hash while codeHash received "". Do not "tidy" this into alphabetical or
// by-importance order; the order is an interface fact, not a style choice.
// TestInsertPairingCodeBindsUserIDFirst is the test that fails if it changes.
//
// codeHash MUST already be the SHA-256 hex digest of the code (auth.HashToken's
// output). The store cannot check that — there is no CHECK constraint on
// code_hash and must not be one — so this doc comment is the only guard. Passing
// plaintext would store a working credential in a column whose whole purpose is
// to hold nothing presentable.
//
// userID is "" for "no owner", which is every code minted while the website card
// is unbuilt; it is written as NULL (see toNullableText). expiresAt is stored as
// given, so the caller's clock decides expiry — the claim then compares it
// against the DATABASE clock with now(), so the two can only disagree by however
// far apart those clocks are.
//
// Returns ErrDisabled when no pool exists. A duplicate codeHash is a 23505 and
// is reported as a wrapped error, not silently ignored: 256 bits means a
// collision is a bug, not a race.
func (p *PG) InsertPairingCode(ctx context.Context, userID, codeHash, deviceName string, expiresAt time.Time) error {
	if p.pool == nil {
		return fmt.Errorf("store: insert pairing code: %w", ErrDisabled)
	}
	if _, err := p.pool.Exec(ctx, insertCodeSQL, toNullableText(userID), codeHash, deviceName, expiresAt); err != nil {
		return fmt.Errorf("store: insert pairing code: %w", err)
	}
	return nil
}

// insertCodeSQL is the mint's write. $1 is the owner and may be NULL; the
// remaining three are NOT NULL columns in pairing_codes.
const insertCodeSQL = `INSERT INTO pairing_codes (user_id, code_hash, device_name, expires_at)
     VALUES ($1, $2, $3, $4)`

// ClaimPairingCode consumes the pairing code whose hash is codeHash and creates
// the device it names, in one transaction. It returns the new device's id and
// its PLAINTEXT token — the only moment the token exists in the clear, and the
// caller must show it once and never log it.
//
// A code is single-use because consumed_at is stamped inside the same
// transaction that inserts the device. A second claim of the same hash fails
// with ErrCodeConsumed; an expired one with ErrCodeExpired; a hash that was
// never inserted with ErrCodeNotFound; anything the classification read cannot
// label with ErrCodeUnknown. Every one of those is a sentinel, so the caller
// branches with errors.Is and never with a string comparison.
//
// Two concurrent claims of one code cannot both succeed — see claimPairingCode
// for why that is a PostgreSQL guarantee rather than an application lock.
func (p *PG) ClaimPairingCode(ctx context.Context, codeHash string) (deviceID, token string, err error) {
	if p.pool == nil {
		return "", "", fmt.Errorf("store: claim pairing code: %w", ErrDisabled)
	}
	return p.claimPairingCode(ctx, codeHash)
}

// DeviceByTokenHash returns the id and name of the ACTIVE device whose stored
// token hash matches.
//
// tokenHash MUST already be a hash; see InsertPairingCode. Revoked devices are
// NOT returned: `revoked_at IS NULL` is part of the lookup, which is exactly
// what the devices_active_token_idx partial index (0001_init.sql:39-41) exists
// for, and it keeps the verifier's job down to a hash lookup plus a nil check.
// No match is pgx.ErrNoRows, wrapped — match with errors.Is, never ==, because
// pgx.ErrNoRows is a proxy error.
//
// The two-string return is deliberate. Returning an auth.Device would make this
// package import internal/auth, and that import is the one thing keeping the
// persistence layer free of HTTP.
func (p *PG) DeviceByTokenHash(ctx context.Context, tokenHash string) (id, name string, err error) {
	if p.pool == nil {
		return "", "", fmt.Errorf("store: device by token hash: %w", ErrDisabled)
	}

	// The inferred type is pgx.Row, which p.pool.QueryRow (a *pgxpool.Pool)
	// returns; spelling it out adds nothing the call does not already say. What
	// IS worth saying once, here, is what Scan on that row does:
	// pgx's Row.Scan returns only an error — unlike database/sql's, it has no
	// three-value form. An absent row comes back as pgx.ErrNoRows, a proxy over
	// sql.ErrNoRows, so it is matched with errors.Is and never with ==.
	row := p.pool.QueryRow(ctx, deviceSQLName, tokenHash)
	if scanErr := row.Scan(&id, &name); scanErr != nil {
		return "", "", fmt.Errorf("store: no active device for token: %w", scanErr)
	}

	if err := p.touchLastUsed(ctx, id, lastUsedThrottle); err != nil {
		// Best effort, and the request still succeeds. A visibility column must
		// not be able to turn lever's auth path into an outage: the timestamp is
		// worth less than the request, and the failure is logged so a permanently
		// broken stamp is visible rather than silent.
		//
		// Nothing here may log a token. The device id is identity, not a
		// credential, so it is safe (auth.Device's doc, pairing.go:128-130).
		p.logger.Warn("store: could not stamp last_used_at",
			"device_id", id, "error", err)
	}
	return id, name, nil
}

// RevokeDevice stamps revoked_at on a device so its token stops working. The row
// is kept, so audit history survives a lost machine.
//
// The UPDATE carries `AND revoked_at IS NULL`, so an already-revoked device
// matches zero rows and is reported the same way an unknown device is. That is a
// deliberate loss of distinction: the token is dead either way, and a caller
// that needs to tell "revoked just now" from "revoked long ago" can read
// revoked_at, which is stamped and kept. Do not add a read to defend the
// difference.
//
// Zero rows therefore means "already revoked, or never existed", and is reported
// as a wrapped error, not silently accepted: a caller that believes it revoked
// something should find out here.
func (p *PG) RevokeDevice(ctx context.Context, deviceID string) error {
	if p.pool == nil {
		return fmt.Errorf("store: revoke device: %w", ErrDisabled)
	}

	tag, err := p.pool.Exec(ctx, revokeSQL, deviceID)
	if err != nil {
		return fmt.Errorf("store: revoke device: %w", err)
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("store: revoke device %s: %w", deviceID, errDeviceNotRevocable)
	}
	return nil
}

// touchLastUsed stamps last_used_at if the throttle window has elapsed. It is
// deliberately best-effort: an error is returned so the caller can log it, and a
// zero-rows result is the NORMAL outcome, not a failure.
//
// That last clause is the one to unlearn from the method directly above.
// RevokeDevice treats zero rows as the signal and returns an error, because a
// caller that believes it revoked something should find out; here zero rows is
// what a correct touch looks like on most requests, because the WHERE clause is
// the throttle and most requests are still inside the window. The row count is
// therefore not even read — see the comment at the Exec below.
func (p *PG) touchLastUsed(ctx context.Context, deviceID string, window time.Duration) error {
	if p.pool == nil {
		return fmt.Errorf("store: touch last used: %w", ErrDisabled)
	}

	// The row count is discarded on purpose. Unlike RevokeDevice, nothing branches
	// on it: the throttle already decided inside the statement, so a zero count is
	// the expected result on most requests and a one is the equally expected first
	// stamp. Reading RowsAffected here would only invite someone to turn "no rows"
	// back into an error, which would log a warning on every authenticated request.
	if _, err := p.pool.Exec(ctx, touchLastUsedSQL, deviceID, window); err != nil {
		return fmt.Errorf("store: touch last used: %w", err)
	}
	return nil
}

// errDeviceNotRevocable says nothing changed: the device does not exist, or was
// already revoked. It is not one of the four claim sentinels — it is not a claim
// outcome — but it is a sentinel rather than a string so a caller that needs to
// tell "revoked just now" from "nothing to revoke" can do it without matching
// text.
var errDeviceNotRevocable = errors.New("device is not revocable (unknown or already revoked)")

// claimPairingCode runs the claim: one read-committed transaction, one
// conditional UPDATE, one device INSERT.
//
// READ-COMMITTED IS A STATED CHOICE, not an inherited accident. pgx's Pool.Begin
// passes an empty pgx.TxOptions{}, whose zero IsoLevel IS read-committed
// (pgxpool/pool.go:859-861), so this is the level lever runs at — and it is the
// right one:
//
//   - The conditional UPDATE is the mechanism. Under read-committed PostgreSQL
//     re-evaluates the WHERE clause against the newest committed tuple version
//     (EvalPlanQual), so the loser of a race sees consumed_at IS NOT NULL and
//     updates zero rows. That is the whole concurrency story; nothing here needs
//     a stronger isolation level.
//   - SERIALIZABLE is rejected: it buys nothing over the conditional UPDATE,
//     adds a retry loop lever has no home for, and would turn the common replay
//     case into "serialization failure -> retry -> maybe zero rows".
//   - FOR SHARE is wrong (two shared locks both succeed). SKIP LOCKED is wrong
//     (it would silently take a DIFFERENT code, which a claim must never do).
//   - Expiry lives in the WHERE clause, so a sweep can never race it: a sweep is
//     hygiene, never correctness, and the claim is correct with zero rows swept.
//     now() rather than a Go time.Time, so the app clock and the DB clock cannot
//     disagree.
//
// The stamp and the INSERT MUST share this transaction. Read-committed is
// per-statement by default, so without an explicit BEGIN a crash between them
// would burn the code without creating the device. The in-tree pattern is
// migrations.applyOne (internal/store/migrations/runner.go:213-238) — pool.Begin,
// defer Rollback, Exec, Commit.
//
// Two parameterised calls, not one SQL blob: applyOne's multi-statement trick
// rides the SIMPLE query protocol, which cannot carry parameters
// (runner.go:223-226 — "pgx sends a statement with no arguments over the simple
// query protocol, which is the only PostgreSQL protocol that accepts a
// multi-statement string"). A parameterised claim is the extended protocol, so
// the file-as-script trick does not apply here.
//
// No BEGIN/COMMIT text appears in the SQL: pgx manages the transaction block,
// and writing them by hand inside a managed transaction is how you end up with
// "there is already a transaction in progress".
func (p *PG) claimPairingCode(ctx context.Context, codeHash string) (deviceID, token string, err error) {
	tx, err := p.pool.Begin(ctx)
	if err != nil {
		return "", "", fmt.Errorf("store: begin claim: %w", err)
	}
	// Rollback after a successful commit fails harmlessly; discarding that error
	// is what keeps every early return below leak-free.
	defer func() { _ = tx.Rollback(ctx) }()

	tag, err := tx.Exec(ctx, claimSQL, codeHash)
	if err != nil {
		return "", "", fmt.Errorf("store: claim pairing code: %w", err)
	}
	if tag.RowsAffected() == 0 {
		// The UPDATE matched nothing. That IS the answer — nothing below can
		// turn it into a success — and the read that follows only labels it.
		return "", "", p.classifyFailedClaim(ctx, tx, codeHash)
	}

	// One stamp, one pass. The claimed row's device_name and user_id are read
	// with a separate SELECT rather than through the UPDATE's RETURNING clause:
	// pgx's Exec discards result rows, and re-running claimSQL to get them would
	// both double-stamp consumed_at and lose the row to its own `consumed_at IS
	// NULL` predicate. The transaction is uncommitted, so this read sees the
	// winner's own stamp and nobody else's.
	var (
		deviceName string
		userID     string
	)
	if err = tx.QueryRow(ctx, claimedCodeSQL, codeHash).Scan(&deviceName, &userID); err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			// Unreachable while this transaction holds the row: it was stamped
			// one statement ago and not yet committed. Reported rather than
			// ignored so a future change that breaks that invariant fails loudly
			// instead of minting a device with an empty name.
			return "", "", fmt.Errorf("store: claim pairing code: %w", ErrCodeUnknown)
		}
		return "", "", fmt.Errorf("store: claim pairing code: read the claimed row: %w", err)
	}

	token, err = mintDeviceToken()
	if err != nil {
		return "", "", fmt.Errorf("store: claim pairing code: %w", err)
	}
	// The ONE hash. See the file header: hashing this again anywhere downstream
	// would store sha256(sha256(token)) and lock out every device.
	//
	// Arguments in deviceSQL's own order: name, owner (possibly NULL), token hash.
	// codeHash is NOT passed here — the statement binds three parameters and
	// deviceSQL's $1 is the name, not the code hash.
	if err = tx.QueryRow(ctx, deviceSQL, deviceName, toNullableText(userID), hashToken(token)).
		Scan(&deviceID); err != nil {
		return "", "", fmt.Errorf("store: claim pairing code: create the device: %w", err)
	}

	if err = tx.Commit(ctx); err != nil {
		return "", "", fmt.Errorf("store: claim pairing code: commit: %w", err)
	}
	return deviceID, token, nil
}

// classifyFailedClaim labels a zero-row claim. It runs INSIDE the transaction,
// before the rollback, so the state it reads is the state the failed UPDATE
// actually saw.
func (p *PG) classifyFailedClaim(ctx context.Context, tx pgx.Tx, codeHash string) error {
	var (
		consumedAt *time.Time
		expiresAt  time.Time
	)
	err := tx.QueryRow(ctx, claimStateSQL, codeHash).Scan(&consumedAt, &expiresAt)
	if errors.Is(err, pgx.ErrNoRows) {
		// No row carries this hash at all. Both timestamps stay zero and are
		// ignored, which is why `found` is a parameter of classifyClaimFailure
		// rather than a sentinel value in consumedAt.
		return fmt.Errorf("store: claim pairing code: %w", ErrCodeNotFound)
	}
	if err != nil {
		return fmt.Errorf("store: claim pairing code: classify: %w", err)
	}
	return fmt.Errorf("store: claim pairing code: %w",
		classifyClaimFailure(true, consumedAt, expiresAt, time.Now()))
}

// classifyClaimFailure labels a zero-row claim. It NEVER drives a decision — the
// decision was already made by the zero-row UPDATE — it only says which sentinel
// to return, so that a client whose code has expired is told to re-mint rather
// than told to guess.
//
// found is false when the classification SELECT returned no row at all, which is
// the one state the two timestamps cannot express. It is a separate parameter
// rather than a sentinel value in consumedAt, because "no row" and "a row with
// consumed_at NULL and expires_at in the future" are genuinely different facts
// and collapsing them would put ErrCodeNotFound back inside ErrCodeUnknown,
// which is the ambiguity this function exists to remove.
//
// consumed_at is nullable (0001_init.sql:52) so it scans into *time.Time;
// expires_at is NOT NULL (0001_init.sql:51) so it scans into time.Time. pgx
// refuses a NULL into a non-nullable target ("cannot scan NULL into *string"),
// which is why the two differ. When found is false both timestamp arguments are
// ignored — the caller passes zero values — so the caller must not scan into a
// time.Time that was never populated.
//
// Returns ErrCodeNotFound when found is false, ErrCodeConsumed when consumed_at
// is set, ErrCodeExpired when it is not and expires_at has passed, and
// ErrCodeUnknown for anything else — including a row whose owner was deleted,
// which is claimable but unowned.
//
// The consumed_at check runs FIRST. A code that is both consumed and expired
// reports ErrCodeConsumed: the stamp is the fact that happened, and reporting
// "expired" for a code that was already used would send the client off to re-mint
// a code that exists and could have been claimed.
func classifyClaimFailure(found bool, consumedAt *time.Time, expiresAt, now time.Time) error {
	if !found {
		return ErrCodeNotFound
	}
	if consumedAt != nil {
		return ErrCodeConsumed
	}
	if expiresAt.Before(now) {
		return ErrCodeExpired
	}
	return ErrCodeUnknown
}

// toNullableText maps "" to a SQL NULL and anything else to the string. userID
// is a string throughout the Go layer and "" means "no owner", so this is the
// one place that mapping exists.
func toNullableText(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// mintDeviceToken produces "<deviceTokenPrefix><44 url-safe base64 chars from 32
// random bytes>", the same shape auth.NewDeviceToken mints.
//
// The token is minted HERE rather than by the caller because the claim's INSERT
// needs its hash inside the same transaction that stamps the code, and the
// design's SQL puts token_hash on that INSERT.
func mintDeviceToken() (string, error) {
	buf := make([]byte, tokenRandomBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	// RawURLEncoding: no padding, and '-'/'_' instead of '+'/'/' so the value
	// survives URLs, shell quoting and copy-paste from a terminal.
	return deviceTokenPrefix + base64.RawURLEncoding.EncodeToString(buf), nil
}

// hashToken is store's LOCAL copy of auth.HashToken: SHA-256 over the input,
// rendered as 64 chars of lowercase hex.
//
// It exists only for the device token this package mints inside
// claimPairingCode. It is NOT a general-purpose hash and must never be used on
// anything that arrived from a caller — an incoming code or bearer token is
// already a hash by the time it reaches this package.
//
// The duplication of auth.HashToken is FORCED, not lazy: internal/store must not
// import internal/auth, and the claim's SQL puts token_hash inside the
// transaction, so the hash has to be computed here. It is bounded by
// TestHashShapeIsSHA256Hex (unit, pins this function against published SHA-256
// vectors) and by TestStoredTokenHashIsSHA256HexOfTheReturnedToken (integration,
// pins the stored value's shape). Both check the FUNCTION, never a recomputation
// with this same helper. If auth.HashToken ever changes algorithm, both must
// change together, and the file header's invariant is what says why that matters.
func hashToken(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
