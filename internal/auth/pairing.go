// Package auth is the device pairing and authentication seam.
//
// Lever has no passwords. An Archimedes client pastes a one-time pairing code
// that lever mints and claims it exactly once for a long-lived device token,
// then presents that token as a bearer credential on later API calls.
//
// This package holds the minting and hashing primitives, the sentinel errors
// that say *why* a claim failed, the middleware that authenticates a request,
// and PairingService, which turns a minted code into a device over the
// PairingStore seam. auth imports nothing of ours: PairingStore and
// TokenVerifier are declared here, in the consuming package, so the persistence
// implementation can satisfy PairingStore and *PairingService can satisfy
// TokenVerifier without either side importing the other.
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
	"log/slog"
	"net/http"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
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
}

// String renders the device for logging. It exists so a device can never be
// logged as a raw struct that a future field could turn into a leak.
//
// It deliberately renders only ID and Name, and Scope is NOT added to it: the
// point of the method is that logging a device goes through a fixed pair of
// fields rather than through whatever the struct happens to hold.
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
	// with the device name it will create, its owner, and its expiry.
	//
	// codeHash must already be HashToken(code): plaintext never crosses this
	// boundary. userID is the owning user's id, or "" for no owner. Codes minted
	// by an operator (internal/cmd/mintpair) still pass "", and the claim copies
	// "" onto the device it creates; a code minted for a signed-in human passes
	// the id UserService.Provision returned, and the claim copies that onto the
	// device. Both owner columns are nullable (0002_users_and_owner.sql), so the
	// "" contract is still true — what changed is that a non-empty id can now
	// reach here, because `users` has a writer.
	// expiresAt is an absolute instant; the store compares it against now()
	// on the database's clock, not the application's.
	InsertPairingCode(ctx context.Context, userID, codeHash, deviceName string, expiresAt time.Time) error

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
	// returning its id, name and scope. A device that must not authenticate any
	// more (revoked_at set) is not returned at all, and neither is an unknown
	// hash: return a non-nil error, which the service reports as ErrInvalidToken.
	// That is the same contract DeviceByTokenHash carries.
	//
	// It exists beside DeviceByTokenHash rather than replacing it, and returns
	// three strings rather than a Device, for the reason in the interface doc
	// above: the persistence layer must satisfy this interface without importing
	// auth.
	DeviceScopeByTokenHash(ctx context.Context, tokenHash string) (id, name, scope string, err error)

	// RevokeDevice sets revoked_at on a device so its token stops working. The
	// row stays: audit history survives revocation.
	RevokeDevice(ctx context.Context, deviceID string) error
}

// PairingService mints pairing codes, claims them for devices, revokes devices,
// and verifies device tokens.
//
// It is the orchestrating layer over PairingStore: it mints the entropy
// (NewPairingCode), hashes before anything crosses into the store
// (HashToken), owns the TTL (PairingCodeTTL), bounds and sanitises the device
// name (MaxDeviceNameLength), and turns whatever the store reports back into the
// sentinel errors a caller branches on. It owns no SQL and no HTTP status code.
//
// No secret is ever logged and never interpolated into an error: a pairing code
// and a device token are shown once and only their hashes are stored, so a log
// line carrying one is a leak at any level, debug included.
type PairingService struct {
	store  PairingStore
	logger *slog.Logger
}

// NewPairingService builds the pairing service over its store. A nil logger
// falls back to slog.Default.
func NewPairingService(store PairingStore, logger *slog.Logger) *PairingService {
	if logger == nil {
		logger = slog.Default()
	}
	return &PairingService{store: store, logger: logger}
}

// sanitizeDeviceName bounds and cleans a caller-supplied device name.
//
// It returns an error rather than truncating, because a caller that sends a
// 40 KB name should hear "too long" instead of getting a device quietly named
// after the first hundred characters. Every control character is stripped and
// the result is trimmed, so no CR, LF or delimiter can reach the store or a log
// record. The bound follows server's maxRequestIDLen, which bounds header text
// for the same reason; auth cannot import it, so it has its own.
//
// The error messages name the bound and never the name, so a rejected request
// cannot smuggle its own text back through a log line.
func sanitizeDeviceName(name string) (string, error) {
	if utf8.RuneCountInString(name) > MaxDeviceNameLength {
		return "", fmt.Errorf("auth: device name is longer than %d characters", MaxDeviceNameLength)
	}

	var b strings.Builder
	b.Grow(len(name))
	for _, r := range name {
		if unicode.IsControl(r) {
			continue
		}
		b.WriteRune(r)
	}

	clean := strings.TrimSpace(b.String())
	if clean == "" {
		return "", errors.New("auth: device name is empty")
	}
	return clean, nil
}

// MintPairingCode creates a one-time pairing code for a new device named
// deviceName, owned by userID, and returns the plaintext code to display in
// Archimedes. Only its HashToken form is ever stored; the code is claimable for
// PairingCodeTTL and yields exactly one device.
//
// ARGUMENT ORDER IS BINDING: (ctx, userID, deviceName string). userID goes
// second, immediately after ctx, to match PairingStore.InsertPairingCode's
// binding order — every parameter after ctx is a string, so a reordering here
// would NOT fail to compile: the store would receive the device name where the
// owner belongs and "" where the code hash belongs. Do not "tidy" this into
// alphabetical or by-importance order; the order is an interface fact.
//
// userID is "" for "no owner", which is a supported state and what an
// operator-run mintpair passes: the claim copies "" onto the device it creates
// and both owner columns are nullable (0002_users_and_owner.sql). A human
// session passes the id UserService.Provision returned.
//
// deviceName is supplied here, by the trusted caller, because the claim path has
// no other way to receive it: claiming cannot override it. It is capped at
// MaxDeviceNameLength runes and stripped of control characters before it reaches
// the store or a log record, and the error paths never echo it back.
//
// The returned code is the only copy that exists. It is shown once, is never
// logged, and cannot be recovered from the database.
func (s *PairingService) MintPairingCode(ctx context.Context, userID, deviceName string) (string, error) {
	if s.store == nil {
		return "", fmt.Errorf("auth: mint pairing code: %w", ErrStoreUnavailable)
	}

	name, err := sanitizeDeviceName(deviceName)
	if err != nil {
		return "", fmt.Errorf("auth: device name: %w", err)
	}

	code, err := NewPairingCode()
	if err != nil {
		return "", fmt.Errorf("auth: mint pairing code: %w", err)
	}

	// Before this card "" was the only value that ever reached here: nothing
	// populated users (ADR 0001). A human session supplies a real id; an
	// operator-run mintpair still passes "", and the claim copies "" onto an
	// unowned device, which is why both owner columns stay nullable.
	// Passing the plaintext nowhere but the hasher is the point.
	if err := s.store.InsertPairingCode(
		ctx, userID, HashToken(code), name, time.Now().Add(PairingCodeTTL),
	); err != nil {
		return "", fmt.Errorf("auth: store pairing code: %w", err)
	}

	s.logger.Debug("minted pairing code", "device_name", name, "ttl", PairingCodeTTL.String())
	return code, nil
}

// ClaimPairingCode claims a pairing code presented by a client, creating the
// device and returning its long-lived device token. The code is single use: a
// second claim of the same code fails, and the token is shown once — only its
// hash is stored, so it can never be re-displayed.
//
// The device is named after the name the code was minted with. The presented
// code cannot carry a name, a length or an owner: those were fixed at mint time
// by the trusted caller.
//
// The returned string is the DEVICE TOKEN and nothing else. The store's claim
// also produces a device id, and it is deliberately not forwarded: the design's
// error table specifies "201 + token" and RFC 8628 §3.3's token response carries
// no device identifier. Do not widen this signature to return it.
//
// A failed claim returns the store's error wrapped with %w and NOTHING else.
// The persistence package cannot import auth, so that error carries the store's
// own claim sentinel rather than an ErrCode* declared here, and re-labelling it
// would need an import the dependency rule forbids. Do not branch on their
// identity here either: pass the wrapped value through unchanged, because
// errors.Is matches by identity and the store's value is the only thing the HTTP
// layer — the one package that imports both — can classify. Callers that hold an
// error from a fake or a test store will see the ErrCode* above; that is the
// documented taxonomy, not the real path.
//
// Nothing in this method logs or errors with the presented code, and nothing in
// it re-hashes the returned token.
func (s *PairingService) ClaimPairingCode(ctx context.Context, code string) (string, error) {
	if s.store == nil {
		return "", fmt.Errorf("auth: claim pairing code: %w", ErrStoreUnavailable)
	}

	// HashToken appears on the claim path exactly once, here, to compute the
	// LOOKUP KEY for the presented pairing code. It must never appear on the
	// token that comes back: the store minted that token inside the claim
	// transaction and already stored its hash, so hashing it again would write
	// sha256(sha256(token)) while returning token, and every device ever
	// issued would then fail DeviceByTokenHash forever.
	deviceID, token, err := s.store.ClaimPairingCode(ctx, HashToken(code))
	if err != nil {
		// %w and nothing else, and no substitution: the store's wrapped
		// sentinel is the only thing the HTTP layer's chain can match on,
		// and the code itself is never in this message.
		return "", fmt.Errorf("auth: claim pairing code: %w", err)
	}

	// deviceID is logged and otherwise dropped. It is identity, not a
	// credential, and the settled response shape keeps it out of the response.
	s.logger.Debug("claimed pairing code", "device_id", deviceID)
	return token, nil
}

// RevokeDevice invalidates a device's token. The device row stays so audit
// history survives; its token stops authenticating immediately.
func (s *PairingService) RevokeDevice(ctx context.Context, deviceID string) error {
	if s.store == nil {
		return fmt.Errorf("auth: revoke device: %w", ErrStoreUnavailable)
	}
	if err := s.store.RevokeDevice(ctx, deviceID); err != nil {
		return fmt.Errorf("auth: revoke %s: %w", deviceID, err)
	}

	s.logger.Debug("revoked device", "device_id", deviceID)
	return nil
}

// VerifyDeviceToken satisfies TokenVerifier, so a *PairingService can be handed
// straight to RequireDeviceToken: it resolves a raw bearer token to the device
// that holds it.
//
// The token is hashed here and only its hash crosses into the store. A device
// the store will not return — unknown or revoked — is ErrInvalidToken, which the
// middleware reports as a 401 and deliberately does not distinguish. Any other
// error means the check could not be performed and is reported as a service
// failure, never as an invalid token.
//
// The constant-time compare lives in VerifyDeviceTokenWithScope, not here, and
// it is DEAD ON EVERY INPUT as written — it re-hashes the token it just hashed
// and compares the two, so it is true by construction and no test can reach the
// branch. It stays because the settled contract on this method calls for the
// idiom, not because it can fail; the honest account is recorded at that call
// site. Do not cite it as a second verification of the store's result. Device
// deliberately carries no hash field — it is identity only, so it is safe to log
// — which is why any hash on that path is recomputed rather than read off the
// Device.
//
// It delegates to VerifyDeviceTokenWithScope rather than reading DeviceByTokenHash
// directly, because this is the method the middleware calls and the middleware
// decides 403 from Device.Scope. A Device assembled here WITHOUT a scope carries
// "", which covers nothing, so every real device would be refused on every
// protected route — a lockout that no unit test of the middleware would catch,
// since its fakes hand back a scope. DeviceByTokenHash is therefore unreachable
// from this package today; it stays on the interface because its two-string shape
// is what keeps internal/store from importing auth and it is pinned by an
// assertion on *store.PG.
func (s *PairingService) VerifyDeviceToken(ctx context.Context, token string) (Device, error) {
	return s.VerifyDeviceTokenWithScope(ctx, token)
}
