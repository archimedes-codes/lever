// The device lookups and the two writes that hang off them: resolving a bearer
// token's hash to an ACTIVE device, retiring one, and keeping its last_used_at
// current. These are the statements the authenticated path runs on every request,
// which is why they have a file of their own rather than sitting inside the
// pairing file that declares the interface they serve.
//
// WHY THIS IS A SEPARATE FILE and not a third subject bolted onto store_pairing.go:
// AGENTS.md's "one subject per file, named for its subject", and store_pairing.go's
// own header already names store_devices.go as the expected sibling pattern. The
// pairing file crossed AGENTS.md's 600-line tripwire in the commit that added
// DeviceScopeByTokenHash, and the split that card owed is the one it got here —
// while the reason for it is still obvious. The seam is the SUBJECT, not a line
// count: the four methods below are one thing (a token hash in, a device out, and
// a stamp), and nothing else in the tree shares it.
//
// WHY THE SCOPED LOOKUP IS THE ONE THAT GROWS, when it grows: it is the only one
// of the two on the auth path, so a fact every authenticated request needs
// belongs in its statement rather than in a second query on every request. The
// owner id is the first such fact, and it arrives the way the scope does — as
// another string of the same row — which is why deviceSQLScope reads
// COALESCE(user_id, '') while deviceSQLName stays exactly as narrow as it was.
//
// THE DEPENDENCY RULE IS THE SAME ONE store_pairing.go states, and it holds here
// for the same reason: no import of internal/auth, ever. *PG satisfies
// auth.PairingStore STRUCTURALLY, so every method here names only string,
// time.Time and error — types both packages already have. The two lookups differ
// only in the strings they return AFTER the name, and those extra strings are why
// DeviceScopeByTokenHash is a NEW method rather than a widened DeviceByTokenHash:
// widening would drag an auth type across the seam. The shapes of all five methods
// are pinned by the reflect assertion in store_pairing_test.go, which is where a
// reader who is about to widen one should look first.
//
// THE ONE PROPERTY THIS FILE OWNS, because a database is the only place the
// opposite is visible: last_used_at is stamped by EXACTLY ONE of the two lookups,
// and it is DeviceScopeByTokenHash, because that is the one every authenticated
// request runs. Putting the stamp on a lookup nothing calls is not a slow stamp,
// it is no stamp — the regression this file came out of left devices.last_used_at
// NULL forever while GET /v1/devices/current reported "last_used_at": null for a
// device that had been calling it for a month.
// TestScopedLookupIsTheOneSiteThatStampsLastUsedAt
// in store_pairing_test.go is the unit-level guard on exactly that, and
// TestDeviceLookupStampsLastUsedAtOncePerWindow in the integration file is the
// proof against a real Postgres.

package store

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// revokeSQL stamps a device revoked. Zero rows means either that the device does
// not exist or that it was already revoked; both are reported as "nothing
// changed" rather than distinguished, because the token is dead either way.
const revokeSQL = `UPDATE devices SET revoked_at = now() WHERE id = $1 AND revoked_at IS NULL`

// deviceSQLName is the active-device lookup. It carries `revoked_at IS NULL` —
// see DeviceByTokenHash's doc comment for why the revoked filter belongs in the
// query and not in the caller. This is the shape the devices_active_token_idx
// partial index in 0001_init.sql was built for.
const deviceSQLName = `SELECT id, name FROM devices WHERE token_hash = $1 AND revoked_at IS NULL`

// deviceSQLScope is the scoped active-device lookup, and it is a SECOND statement
// beside deviceSQLName rather than a widening of it — see
// DeviceScopeByTokenHash for why both exist. Same revoked filter for the same
// reason: a revoked device's token is dead, so its scope must not be handed to a
// verifier.
//
// THE FOURTH COLUMN IS THE DEVICE'S OWNER. It is read here rather than by a
// second statement because this is the statement the auth path already runs on
// every request: auth.Device.UserID — the value an owner-scoped route scopes
// itself by — comes out of the authenticating device's OWN ROW, so a handler
// cannot reach it from a path, a body or a header. That is the whole of the
// ownership guarantee, and it is why no UserOfDevice method was added beside it:
// a second query per request would buy the same number and move the derivation
// out of the statement that needs it.
//
// The tree's existing NULL convention is not new either: claimedCodeSQL reads a
// nullable owner back with COALESCE over user_id and an empty-string default, and
// ""-means-no-owner is the contract MintPairingCode already honours for an
// operator-run mintpair. A NULL is an UNOWNED device, and it is not an error.
const deviceSQLScope = `SELECT id, name, scope, COALESCE(user_id, '') FROM devices WHERE token_hash = $1 AND revoked_at IS NULL`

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

// DeviceByTokenHash returns the id and name of the ACTIVE device whose stored
// token hash matches.
//
// It does NOT stamp last_used_at. The stamp lives on DeviceScopeByTokenHash,
// because that is the lookup the authenticated path runs — see that method's doc
// for the regression this arrangement came out of, and for why exactly one of the
// two lookups stamps.
//
// tokenHash MUST already be a hash; see InsertPairingCode. Revoked devices are
// NOT returned: `revoked_at IS NULL` is part of the lookup, which is exactly
// what the devices_active_token_idx partial index in 0001_init.sql exists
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
	return id, name, nil
}

// DeviceScopeByTokenHash returns the id, name, scope and OWNER of the ACTIVE
// device whose stored token hash matches.
//
// WHY THIS IS A SECOND METHOD BESIDE DeviceByTokenHash RATHER THAN A WIDENING OF
// IT, and why both stay. They are not both on the hot path: DeviceByTokenHash is
// the method auth.PairingStore declares and the one cmd/lever's adapter and its
// tests are written against, and its two-string return is what keeps
// internal/auth out of this package — a shape the reflect assertion in
// store_pairing_test.go pins, so widening it here would not compile the sibling
// packages that were written against the interface. DeviceScopeByTokenHash is what
// the scope verifier calls: it needs the scope next to the id, and returning the
// extra strings from a NEW method costs nothing the old one was paying. Nothing
// should replace the other; if a future card wants one lookup instead of two, the
// answer is to change auth.PairingStore and this file together, not to widen the
// return in place.
//
// THE FOURTH STRING IS THE DEVICE'S OWNER — devices.user_id of this very row —
// and it is here rather than behind a second query because THIS is the statement
// every authenticated request already runs. auth.Device.UserID is derived from the
// authenticating device's own row in SQL, never from a path, a body or a header,
// which is what makes an owner-scoped route self-scoped by construction; a
// UserOfDevice method called per request would return the same number and put the
// derivation in Go instead of in the statement that needs it. A NULL owner
// (deviceSQLScope's COALESCE) arrives as "", the tree's existing convention for
// "no owner", and is NOT an error.
//
// THIS METHOD STAMPS last_used_at, AND DeviceByTokenHash DOES NOT. The stamp moved
// because THIS is the method the authenticated path runs: auth's PairingService.
// VerifyDeviceToken delegates to VerifyDeviceTokenWithScope, which calls this one,
// and that is what RequireDeviceToken invokes on every request. Stamping only
// DeviceByTokenHash — which was where it lived — left last_used_at NULL forever,
// because DeviceByTokenHash is not reachable from any authenticated request.
//
// Exactly one of the two lookups stamps, so no request can ever stamp twice and
// defeat the throttle that 0003_devices_last_used_at.sql's whole design rests on:
// the WHERE clause is the mechanism, and a second touch per request doubles the
// writes it exists to suppress. A reader who wants both the scope and the stamp
// calls this one; there is nothing else to call.
//
// The stamp is best-effort, and the lookup still succeeds when it fails — a
// visibility column must not be able to turn lever's auth path into an outage. See
// touchLastUsed for why the failure is logged rather than propagated.
//
// tokenHash MUST already be a hash; see InsertPairingCode. Revoked devices are NOT
// returned, for the reason deviceSQLName's comment gives. No match is pgx.ErrNoRows,
// wrapped with %w — cmd/lever/pairing.go matches that sentinel to turn a miss into a
// 401, and a different shape here would put revoked devices back on 503. Match it
// with errors.Is, never with ==, because pgx.ErrNoRows is a proxy error.
func (p *PG) DeviceScopeByTokenHash(ctx context.Context, tokenHash string) (id, name, scope, userID string, err error) {
	if p.pool == nil {
		return "", "", "", "", fmt.Errorf("store: device scope by token hash: %w", ErrDisabled)
	}

	row := p.pool.QueryRow(ctx, deviceSQLScope, tokenHash)
	if scanErr := row.Scan(&id, &name, &scope, &userID); scanErr != nil {
		return "", "", "", "", fmt.Errorf("store: no active device for token: %w", scanErr)
	}

	// THE ONE STAMP ON THE AUTH PATH. Best effort, and the request still succeeds:
	// a visibility column must not be able to turn lever's auth path into an
	// outage — the timestamp is worth less than the request, and the failure is
	// logged so a permanently broken stamp is visible rather than silent. The
	// throttle means most requests match zero rows and write nothing at all, so
	// this costs a statement that does not write, not a write per request.
	//
	// Nothing here may log a token. The device id is identity, not a credential,
	// so it is safe (auth.Device's doc: it carries identity only, so it is safe to
	// log).
	if err := p.touchLastUsed(ctx, id); err != nil {
		p.logger.Warn("store: could not stamp last_used_at",
			"device_id", id, "error", err)
	}
	return id, name, scope, userID, nil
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
// There is no window parameter, and that is a fix rather than a simplification: the
// one production caller and all three integration callers passed lastUsedThrottle,
// so the parameter was a seam that had stopped being one — a value no caller ever
// chose, which read as configurable and was not. lastUsedThrottle's own doc already
// says the throttle IS the mechanism, so the window is named in the body.
//
// Its only caller is DeviceScopeByTokenHash, and that pairing is the whole of the
// auth path's stamping story — see that method's doc for why the stamp sits on the
// scoped lookup rather than here or on DeviceByTokenHash.
//
// That zero-rows-is-normal clause is the one to unlearn from RevokeDevice, which
// sits above in this file and treats zero rows as the signal and returns an error,
// because a caller that believes it revoked something should find out. Here zero
// rows is what a correct touch looks like on most requests, because the WHERE
// clause is the throttle and most requests are still inside the window. The row
// count is therefore not even read — see the comment at the Exec below.
func (p *PG) touchLastUsed(ctx context.Context, deviceID string) error {
	if p.pool == nil {
		return fmt.Errorf("store: touch last used: %w", ErrDisabled)
	}

	// The row count is discarded on purpose. Unlike RevokeDevice, nothing branches
	// on it: the throttle already decided inside the statement, so a zero count is
	// the expected result on most requests and a one is the equally expected first
	// stamp. Reading RowsAffected here would only invite someone to turn "no rows"
	// back into an error, which would log a warning on every authenticated request.
	if _, err := p.pool.Exec(ctx, touchLastUsedSQL, deviceID, lastUsedThrottle); err != nil {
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
