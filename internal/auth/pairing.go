// Package auth — the device pairing and authentication primitives.
//
// Lever has no passwords. An Archimedes client pastes a one-time pairing code
// that lever mints and claims it exactly once for a long-lived device token,
// then presents that token as a bearer credential on later API calls.
//
// This file holds the credential primitives and the boundary's vocabulary: the
// minting and hashing functions (NewPairingCode, NewDeviceToken, HashToken,
// TokenMatches), the token prefixes, the sentinel errors that say *why* a claim
// failed, Device and DeviceFrom, the context key, RequireDeviceToken and its
// bearer-token parsing, and the PairingStore and TokenVerifier interfaces.
//
// PairingService and its methods live in service.go, which is the orchestrator
// over PairingStore. The split is described at the top of that file; this file
// keeps PairingStore beside TokenVerifier and the sentinels because those three
// are one subject — the boundary's vocabulary — and it is not to be moved for
// symmetry.
//
// auth imports nothing of ours: PairingStore and TokenVerifier are declared
// here, in the consuming package, so the persistence implementation can satisfy
// PairingStore and *PairingService can satisfy TokenVerifier without either side
// importing the other.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"
)

// Token prefixes. They are cosmetic but they make a leaked secret
// self-identifying, which helps when scanning logs and incident transcripts.
const (
	// TokenPrefix marks a long-lived device token.
	TokenPrefix = "lever_dev_"
	// PairingCodePrefix marks a one-time pairing code.
	PairingCodePrefix = "lever_pair_"
)

// randomBytes is the entropy behind every minted code and token. 32 bytes is
// 256 bits, so a code is unguessable by enumeration and needs no rate limit to
// be safe against guessing (a rate limit is still added for hygiene later).
const randomBytes = 32

// PairingCodeTTL is how long a minted pairing code stays claimable. Ten minutes
// is the window OpenIddict and Vault ship with; it bounds the phishing window
// of a code that has been read over a shoulder or pasted into the wrong place.
// The claim's expiry test lives in SQL (expires_at > now()), so this constant
// is the mint's side of one agreement — changing it changes what gets stored,
// not what a stored row is judged against.
const PairingCodeTTL = 10 * time.Minute

// MaxDeviceNameLength bounds the device name a caller may supply at mint time.
// It is the in-tree pattern's equivalent of server's maxRequestIDLen, exported
// because the server validates its own request body against the same bound
// rather than discovering it from a 500. 100 runes fits every human label and
// keeps one field of one log record bounded.
const MaxDeviceNameLength = 100

// ErrInvalidToken means the presented token does not authenticate: unknown,
// revoked, or expired. The middleware reports it as a 401 and deliberately
// does not distinguish the three cases, which would leak which devices exist.
var ErrInvalidToken = errors.New("auth: invalid token")

// ErrNotImplemented marks a seam this skeleton declares but does not implement.
// It is returned rather than a zero value so a caller that wires a route too
// early gets a loud failure instead of a silently empty result.
var ErrNotImplemented = errors.New("auth: not implemented; pairing is a later backlog card")

// The three ErrCode* sentinels below are TAXONOMY, not wire values.
//
// No production path returns them: a PairingStore implementation labels a claim
// failure with its OWN sentinel values, and this package passes them through
// untouched with %w. internal/server classifies them, because it is the layer
// that imports both. These three are the documented taxonomy a fake or test
// store implements — DO NOT add an auth-side classifier: errors.Is matches by
// interface identity, not by message, so it can never match a value from another
// package, and a mirror value cannot help either.

// ErrCodeExpired means the pairing code's expires_at has passed. It is distinct
// from ErrCodeUnknown on purpose: RFC 8628 §3.5 requires a client to be able to
// tell "act again" (re-mint a code) from "start over", and those are different
// next moves. The HTTP layer reports it as 410 Gone.
var ErrCodeExpired = errors.New("auth: pairing code expired")

// ErrCodeConsumed means the code's consumed_at is set: it was already claimed,
// and one code yields exactly one device. Distinguishable from ErrCodeExpired
// for forensics, which stamp-and-keep preserves; reported as 409 Conflict.
var ErrCodeConsumed = errors.New("auth: pairing code already claimed")

// ErrCodeUnknown means a pairing code could not be claimed and nothing more
// specific could be said about why. In this package it is the label for the
// state itself: the code cannot be used and no reason can be given.
//
// It is reported with the SAME response as ErrCodeExpired — same status, same
// body — so a client cannot use this error to learn whether a code exists. That
// collapse is a status decision, so it is made in the HTTP layer, not here;
// nothing in this package maps a sentinel to a response.
//
// The persistence layer keeps TWO names for this state — an "unknown" label (a
// row matched the presented hash but nothing could be put on it) and a
// "not found" label (the hash was never inserted at all) — because an operator
// log benefits from telling them apart. A real claim failure therefore arrives
// at the HTTP layer carrying one of the persistence layer's values, not this
// one, and the persistence layer's "unknown" and "not found" values are the two
// collapsed together there, onto the SAME response as expired and under ONE
// message. Do not read this value as "no row matched" in the sense of a fourth
// distinct state, and do not treat its absence from a real handler's match list
// as a gap.
//
// Do not interpolate the presented code into this error, and do not log the
// code alongside it.
var ErrCodeUnknown = errors.New("auth: pairing code unknown")

// ErrStoreUnavailable means the operation could not be performed at all, because
// no PairingStore was configured. It is deliberately NOT ErrNotImplemented: the
// feature is implemented, the deployment has no database, and those are
// different facts that a caller must be able to tell apart (503 vs 501).
//
// A nil store reaches here through NewPairingService, which accepts nil so a
// process can still boot with no database. The service returns this error rather
// than dereferencing a nil interface, which would panic in a request goroutine.
var ErrStoreUnavailable = errors.New("auth: pairing store is not configured")

// Device is the authenticated identity a handler reads from the request
// context. It carries identity only — no token, no token hash — so it is safe
// to log. Log the ID and Name; never log a credential.
type Device struct {
	// ID is the stable device identifier.
	ID string
	// Name is the human-supplied label, e.g. "work-laptop".
	Name string
	// Scope is the permission dimension the token carries, e.g. "lever:device". It is
	// identity-adjacent, never a credential, and safe to log alongside ID and Name.
	Scope string
	// UserID is the users.id of the human who owns this device, or "" when the
	// device is unowned. It is IDENTITY, never a credential, and it is safe to
	// log beside ID and Name. It is read from devices.user_id of the
	// AUTHENTICATING device's own row, in SQL, so no handler can reach it from a
	// path, a body or a header — which is what makes an owner-scoped route
	// self-scoped by construction.
	UserID string
}

// String renders the device for logging. It exists so a device can never be
// logged as a raw struct that a future field could turn into a leak.
//
// It deliberately renders only ID and Name, and Scope is NOT added to it: the
// point of the method is that logging a device goes through a fixed pair of
// fields rather than through whatever the struct happens to hold. UserID is
// absent from it for the same reason: ADR 0005's "adding a field to it would
// undo the one thing it is for" is about the renderer staying a closed set, and
// a caller who wants the owner names it as its own log field —
// VerifyDeviceTokenWithScope does, as "user_id".
func (d Device) String() string { return fmt.Sprintf("device %s (%s)", d.ID, d.Name) }

// contextKey is unexported so no other package can collide with our keys.
type contextKey int

// contextKeyDevice keys the Device value stored in a request context.
const contextKeyDevice contextKey = iota

// DeviceFrom returns the device the RequireDeviceToken middleware injected into
// ctx, if any. Handlers behind that middleware can rely on ok being true.
func DeviceFrom(ctx context.Context) (Device, bool) {
	d, ok := ctx.Value(contextKeyDevice).(Device)
	if !ok || d.ID == "" {
		return Device{}, false
	}
	return d, true
}

// TokenVerifier resolves a raw bearer token to the device that holds it.
//
// The middleware depends on this interface rather than on the database, which
// is what makes the middleware testable today and lets the pairing card supply
// the real implementation by satisfying one method.
type TokenVerifier interface {
	// VerifyDeviceToken returns the Device the token belongs to, including the
	// Scope it carries, or ErrInvalidToken if it does not authenticate. Any
	// other error means the check could not be performed (for example the
	// database is down) and is reported to the client as a service failure, not
	// as an invalid token.
	//
	// The middleware compares the returned Scope against what the route names
	// through ScopeResolver, so a Device whose Scope is empty covers nothing and
	// is refused with 403 rather than waved through.
	VerifyDeviceToken(ctx context.Context, token string) (Device, error)
}

// HashToken returns the lowercase hex SHA-256 of s.
//
// Pairing codes and device tokens are high-entropy, so a plain fast hash is the
// right construction — no bcrypt/scrypt needed — and storing only the hash
// means a database dump does not hand out working credentials. This is the
// function the store must hash with on write and on lookup; changing it
// invalidates every stored credential, so it is pinned by tests.
func HashToken(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// TokenMatches reports whether candidate authenticates against storedHash, in
// constant time. The later verifier uses this instead of == so the comparison
// does not leak how much of a guess was right.
func TokenMatches(storedHash, candidate string) bool {
	return constantTimeEqual(storedHash, HashToken(candidate))
}

// constantTimeEqual compares two strings without timing variation.
func constantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// NewDeviceToken mints a long-lived device token.
func NewDeviceToken() (string, error) {
	return mint(TokenPrefix)
}

// NewPairingCode mints a one-time pairing code.
func NewPairingCode() (string, error) {
	return mint(PairingCodePrefix)
}

// mint produces "<prefix><44 url-safe base64 chars from 32 random bytes>".
func mint(prefix string) (string, error) {
	buf := make([]byte, randomBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("auth: generate random %s: %w", prefix, err)
	}
	// RawURLEncoding: no padding, and '-'/'_' instead of '+'/'/' so the value
	// survives URLs, shell quoting and copy-paste from a terminal.
	return prefix + base64.RawURLEncoding.EncodeToString(buf), nil
}

// RequireDeviceToken returns middleware that requires a valid bearer token whose
// scope covers what the route names. required is supplied by the caller because
// resolving a route is chi's job and auth imports no chi; see ScopeResolver.
//
// It reads "Authorization: Bearer <token>", resolves it through verifier, and
// on success injects the Device into the request context for handlers to read
// with DeviceFrom. Failures are answered here so no handler has to remember to
// check: 401 when the credential does not authenticate, 403 when it does but
// carries too narrow a scope, 503 when the check could not be performed or the
// route declared no scope at all. The token is never logged and never echoed
// back.
//
// A nil verifier is a supported degrade: it becomes unconfiguredVerifier, whose
// single error feeds the 503 arm, so a process can boot before pairing is
// wired. A nil required is NOT a degrade but a caller error — it answers 503
// rather than panicking in a request goroutine — and that arm is the narrower of
// the two 503s: Go never produces a nil func value from a method value, so
// production callers bound to one never reach it. The "this route declares no
// scope" case that actually fires in practice is the resolver returning ok ==
// false, which answers the same 503 and the same fixed message. Nothing is
// logged, because auth has no logger: the middleware is not given one, and a 503
// body is a fixed string by contract.
func RequireDeviceToken(verifier TokenVerifier, required ScopeResolver) func(http.Handler) http.Handler {
	if verifier == nil {
		verifier = unconfiguredVerifier{}
	}
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			token, reason := bearerToken(r)
			if reason != "" {
				unauthorized(w, reason)
				return
			}

			device, err := verifier.VerifyDeviceToken(r.Context(), token)
			switch {
			case errors.Is(err, ErrInvalidToken):
				unauthorized(w, "invalid token")
				return
			case err != nil:
				// The credential may be fine; we just cannot check it. Do not
				// tell the client the token is bad, and do not log the token.
				writeAuthError(w, http.StatusServiceUnavailable, "token lookup failed")
				return
			}

			if required == nil {
				// An explicitly-nil resolver is a CALLER ERROR, and this arm
				// answers it with 503 rather than letting the request goroutine
				// panic on a nil call — the same reasoning ErrStoreUnavailable
				// uses for a nil store.
				//
				// Be honest about when it can fire: required is bound from a
				// method value in production (internal/server passes
				// s.resolveRouteScopes), and Go never yields a nil func value
				// from a method value, so this arm is NOT the reachable
				// undeclared-route case. That case is the ok == false arm below,
				// and it is the one that fires in practice. What remains here is
				// a cheap guard against a caller handing over a literal nil func
				// value, which the nil-resolver test in scope_test.go does on
				// purpose.
				//
				// The message is fixed and names no route pattern: writeAuthError's
				// contract is a fixed string, and a pattern would be a leak of
				// server internals.
				writeAuthError(w, http.StatusServiceUnavailable, "route scope is not declared")
				return
			}

			// The request is passed through untouched. auth never inspects its
			// routing state — it only asks — because reading chi's route
			// context here would either read a mount prefix or corrupt the
			// request's own. See ScopeResolver.
			needed, ok := required(r)
			if !ok {
				writeAuthError(w, http.StatusServiceUnavailable, "route scope is not declared")
				return
			}
			if !needed.Covers(device.Scope) {
				// Authenticated, not authorised. The header carries the server's
				// requirement, not the token's holdings.
				//
				// The decision is UNCONDITIONAL: there is no "an empty
				// requirement means everything" arm. Covers returns false for an
				// empty set and for nil, so a resolver that declares a
				// requirement it cannot satisfy fails closed here rather than
				// serving — ok == false already spells "no requirement declared"
				// and answers 503 above, so ok == true with nothing in the set is
				// a caller's table that contradicts itself, and in an
				// authorisation layer a contradiction is not a grant. Omitting
				// this guard is what turned it into a silent full-access grant.
				insufficientScope(w, needed)
				return
			}

			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), contextKeyDevice, device)))
		})
	}
}

// unconfiguredVerifier is the placeholder RequireDeviceToken falls back to when
// constructed without a verifier, so the mistake surfaces as a 503 rather than
// a nil-pointer panic in a request goroutine.
type unconfiguredVerifier struct{}

// VerifyDeviceToken always fails: no verifier was supplied.
func (unconfiguredVerifier) VerifyDeviceToken(context.Context, string) (Device, error) {
	return Device{}, fmt.Errorf("auth: no token verifier configured: %w", ErrNotImplemented)
}

// bearerToken extracts the raw token from the Authorization header. The scheme
// name is matched case-insensitively (RFC 9110 treats it as case-insensitive)
// and surrounding whitespace is trimmed, since terminals add it.
//
// It reports why a header failed, distinguishing "no credentials" from "wrong
// scheme" because those are different client bugs and neither leaks anything
// about which devices exist.
func bearerToken(r *http.Request) (token string, reason string) {
	raw := strings.TrimSpace(r.Header.Get("Authorization"))
	if raw == "" {
		return "", "missing bearer token"
	}
	scheme, rest, _ := strings.Cut(raw, " ")
	if !strings.EqualFold(scheme, "Bearer") {
		return "", "expected Authorization: Bearer <token>"
	}
	token = strings.TrimSpace(rest)
	if token == "" {
		return "", "missing bearer token"
	}
	return token, ""
}

// PairingStore is the persistence the pairing feature needs. It lives here, in
// the consuming package, so auth does not import store and the pairing card can
// implement and test it independently.
//
// The methods return plain strings and errors rather than types from this
// package on purpose. DeviceByTokenHash returns (id, name) instead of a Device
// so that the persistence implementation satisfies this interface with no
// import of auth, and auth keeps no import of the persistence layer: neither
// side of the boundary names a type from the other. Returning a Device here
// looks tidier and costs a dependency edge from the persistence layer into
// crypto/*, net/http and encoding/*; do not "clean it up".
type PairingStore interface {
	// InsertPairingCode stores the SHA-256 hash of a pairing code together
	// with the device name it will create, its owner, the scope it will hand to
	// the device, and its expiry.
	//
	// codeHash must already be HashToken(code): plaintext never crosses this
	// boundary. userID is the owning user's id, or "" for no owner. Codes minted
	// by an operator (internal/cmd/mintpair) still pass "", and the claim copies
	// "" onto the device it creates; a code minted for a signed-in human passes
	// the id UserService.Provision returned, and the claim copies that onto the
	// device. Both owner columns are nullable (0002_users_and_owner.sql), so the
	// "" contract is still true — what changed is that a non-empty id can now
	// reach here, because `users` has a writer.
	//
	// scope is the scope the claim copies onto the device row it creates, and ""
	// means "the default" rather than "no scope": MintPairingCode substitutes
	// ScopeDevice for "" before the value ever gets here, so an empty string only
	// arrives from a caller that bypassed the service. The claim copies whatever
	// it reads back WITHOUT substituting anything, which is why the substitution
	// has to happen upstream — pairing_codes.scope is NOT NULL DEFAULT
	// 'lever:device' (0011_pairing_code_scope.sql), so a row no migration writes
	// carries the default, and an empty value in that column would produce a
	// device that authenticates and is 403'd on every protected route.
	//
	// THE STORE MUST NOT REJECT A SCOPE, and that is the mint's job rather than
	// an omission: validating a policy value belongs to the layer that receives
	// it from a trusted caller, not to the layer that stores it. A store that
	// grew its own allowlist would be a second place to update when a third
	// scope member lands, which is 0009_notification_queue.sql's reason for
	// refusing a CHECK on `kind` rather than on `status` (:161-167) — a scope
	// is an external vocabulary a later card extends, the same ground as
	// `kind`, so a CHECK there would ship a schema that rejects the very rows
	// the new code writes. Note what that reason is NOT: 0009 does not argue
	// against a CHECK on a growing enum in general, it SHIPS one (:360,
	// `status`). ADR 0014 carries that correction; this states the narrower
	// claim.
	// expiresAt is an absolute instant; the store compares it against now()
	// on the database's clock, not the application's.
	InsertPairingCode(ctx context.Context, userID, codeHash, deviceName, scope string, expiresAt time.Time) error

	// ClaimPairingCode atomically consumes the pairing code whose hash is
	// codeHash, creates the device it names, and returns the new device id and
	// the plaintext token. The atomic consume is what makes a code single-use,
	// and the token is generated inside the same transaction that supplies its
	// hash to the devices INSERT — so it exists only in the return value and in
	// the caller's memory. **The returned token is already minted and already
	// hashed into the row; a caller must pass it through and must never hash it
	// again.**
	//
	// When no row could be claimed, the returned error wraps the IMPLEMENTING
	// store's own claim sentinel, with %w, and this package deliberately places
	// no further constraint on which one: the persistence package cannot import
	// auth, so the values it returns are not the ErrCode* declared above, and
	// any code here that tried to name them would need an import the dependency
	// rule forbids. The caller must therefore not branch on their identity and
	// must not substitute a sentinel of its own — it passes the wrapped error
	// straight through with %w, because that wrapped value is the only thing the
	// HTTP layer, which is the one package that imports both, can classify.
	//
	// The zero-row UPDATE result is the loss signal; the classification is a
	// read-only follow-up SELECT and never drives the decision.
	ClaimPairingCode(ctx context.Context, codeHash string) (deviceID, token string, err error)

	// DeviceByTokenHash looks up the device whose stored token hash matches,
	// returning its id and name. A device that must not authenticate any more
	// (revoked_at set) is not returned at all: return a non-nil error, which the
	// service reports as ErrInvalidToken.
	//
	// The two strings are what keeps the persistence layer from importing auth
	// (see the interface doc above). The service assembles the Device.
	//
	// Its signature is deliberately NOT widened to return a scope. PairingService
	// reads the scope through the second method below instead, because this
	// two-string return is what keeps internal/store from importing internal/auth
	// and its shape is pinned by an assertion on *store.PG.
	DeviceByTokenHash(ctx context.Context, tokenHash string) (id, name string, err error)

	// DeviceScopeByTokenHash looks up the device whose stored token hash matches,
	// returning its id, name, scope and OWNER. A device that must not authenticate any
	// more (revoked_at set) is not returned at all, and neither is an unknown
	// hash: return a non-nil error, which the service reports as ErrInvalidToken.
	// That is the same contract DeviceByTokenHash carries.
	//
	// The fourth string is devices.user_id of that row, read in the SAME statement
	// rather than by a second query, because it is the owner an owner-scoped route
	// scopes itself by and the derivation must live where the row is already read:
	// never in a path, a body or a header. "" means the device is UNOWNED, which is
	// not an error — the tree's NULL convention, the one claimedCodeSQL uses.
	//
	// It exists beside DeviceByTokenHash rather than replacing it, and returns
	// strings rather than a Device, for the reason in the interface doc
	// above: the persistence layer must satisfy this interface without importing
	// auth.
	DeviceScopeByTokenHash(ctx context.Context, tokenHash string) (id, name, scope, userID string, err error)

	// RevokeDevice sets revoked_at on a device so its token stops working. The
	// row stays: audit history survives revocation.
	RevokeDevice(ctx context.Context, deviceID string) error
}
