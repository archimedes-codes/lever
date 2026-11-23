// Package auth is the device pairing and authentication seam.
//
// Lever has no passwords. An Archimedes client pastes a one-time pairing code
// that lever mints, exchanges it for a long-lived device token, and presents
// that token as a bearer credential on later API calls.
//
// This file implements the parts that are self-contained and safe to land
// before the feature: token/code generation, the SHA-256 hashing used before
// anything secret is stored, and the middleware that authenticates a request.
// The database-backed pairing itself is a later card and returns
// ErrNotImplemented rather than a plausible fake.
package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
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

// ErrInvalidToken means the presented token does not authenticate: unknown,
// revoked, or expired. The middleware reports it as a 401 and deliberately
// does not distinguish the three cases, which would leak which devices exist.
var ErrInvalidToken = errors.New("auth: invalid token")

// ErrNotImplemented marks a seam this skeleton declares but does not implement.
// It is returned rather than a zero value so a caller that wires a route too
// early gets a loud failure instead of a silently empty result.
var ErrNotImplemented = errors.New("auth: not implemented; pairing is a later backlog card")

// Device is the authenticated identity a handler reads from the request
// context. It carries identity only — no token, no token hash — so it is safe
// to log. Log the ID and Name; never log a credential.
type Device struct {
	// ID is the stable device identifier.
	ID string
	// Name is the human-supplied label, e.g. "work-laptop".
	Name string
}

// String renders the device for logging. It exists so a device can never be
// logged as a raw struct that a future field could turn into a leak.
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
	// VerifyDeviceToken returns the Device the token belongs to, or
	// ErrInvalidToken if it does not authenticate. Any other error means the
	// check could not be performed (for example the database is down) and is
	// reported to the client as a service failure, not as an invalid token.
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

// RequireDeviceToken returns middleware that requires a valid bearer token.
//
// It reads "Authorization: Bearer <token>", resolves it through verifier, and
// on success injects the Device into the request context for handlers to read
// with DeviceFrom. Failures are answered here so no handler has to remember to
// check: 401 when the credential does not authenticate, 503 when the check
// could not be performed. The token is never logged and never echoed back.
func RequireDeviceToken(verifier TokenVerifier) func(http.Handler) http.Handler {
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

// unauthorized answers a failed authentication. The scheme is advertised
// without a realm string, and never with a token in it.
func unauthorized(w http.ResponseWriter, message string) {
	w.Header().Set("WWW-Authenticate", `Bearer`)
	writeAuthError(w, http.StatusUnauthorized, message)
}

// writeAuthError answers an auth failure with a small JSON body. It is local on
// purpose: auth is a feature package and must not import server, so it cannot
// reuse the server response helper. The message argument is a fixed string from
// this file, never user input, so the literal concatenation cannot inject.
func writeAuthError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	// json.Marshal keeps the escaping correct even though today's messages are
	// fixed strings defined in this file.
	body, err := json.Marshal(map[string]string{"error": message})
	if err != nil {
		body = []byte(`{"error":"internal error"}`)
	}
	_, _ = w.Write(body)
}

// PairingStore is the persistence the pairing feature will need. It lives here,
// in the consuming package, so auth does not import store and the pairing card
// can implement and test it independently.
type PairingStore interface {
	// InsertPairingCode stores the SHA-256 hash of a pairing code together
	// with the device name it will create and its expiry.
	//
	// UNIMPLEMENTED: filled in by the pairing card, together with its store
	// implementation and its own tests.
	InsertPairingCode(ctx context.Context, codeHash, deviceName string, expiresAt time.Time) error

	// ClaimPairingCode atomically consumes the pairing code whose hash is
	// codeHash and creates the device, returning the new device id and the
	// plaintext token. The atomic consume is what makes a code single-use.
	//
	// UNIMPLEMENTED: filled in by the pairing card.
	ClaimPairingCode(ctx context.Context, codeHash string) (deviceID, token string, err error)

	// DeviceByTokenHash looks up the device whose stored token hash matches.
	//
	// UNIMPLEMENTED: filled in by the pairing card.
	DeviceByTokenHash(ctx context.Context, tokenHash string) (Device, error)

	// RevokeDevice sets revoked_at on a device so its token stops working.
	//
	// UNIMPLEMENTED: filled in by the pairing card.
	RevokeDevice(ctx context.Context, deviceID string) error
}

// PairingService mints and redeems pairing codes and verifies device tokens.
//
// Every method here is a declared seam: the signatures, the error contract and
// the doc comments are settled, the bodies are not. Each returns
// ErrNotImplemented so a route wired to it fails loudly. The helpers above
// (NewPairingCode, NewDeviceToken, HashToken, TokenMatches) are real and are
// what the implementation will be built from.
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

// MintPairingCode creates a one-time pairing code for a new device named
// deviceName and returns the plaintext code to display in Archimedes. Only its
// HashToken form is ever stored, and the code expires.
//
// UNIMPLEMENTED: returns ErrNotImplemented. The pairing card implements this
// over PairingStore.InsertPairingCode and NewPairingCode.
func (s *PairingService) MintPairingCode(ctx context.Context, deviceName string) (string, error) {
	return "", fmt.Errorf("auth: mint pairing code for %q: %w", deviceName, ErrNotImplemented)
}

// ClaimPairingCode redeems a pairing code presented by a client, creating the
// device and returning the long-lived device token. Redeeming twice fails.
//
// UNIMPLEMENTED: returns ErrNotImplemented. The pairing card implements this
// over PairingStore.ClaimPairingCode and NewDeviceToken.
func (s *PairingService) ClaimPairingCode(ctx context.Context, code string) (string, error) {
	return "", fmt.Errorf("auth: claim pairing code: %w", ErrNotImplemented)
}

// RevokeDevice invalidates a device's token.
//
// UNIMPLEMENTED: returns ErrNotImplemented. The pairing card implements this
// over PairingStore.RevokeDevice.
func (s *PairingService) RevokeDevice(ctx context.Context, deviceID string) error {
	return fmt.Errorf("auth: revoke %s: %w", deviceID, ErrNotImplemented)
}

// VerifyDeviceToken satisfies TokenVerifier so PairingService can be handed
// straight to RequireDeviceToken once implemented.
//
// The shape is fixed: look the device up by HashToken(token), reject it if
// revoked_at is set, and compare with TokenMatches. Until then it returns an
// error wrapping ErrNotImplemented, which the middleware surfaces as a 503 —
// never as a 401, so an unimplemented feature cannot look like bad credentials.
//
// UNIMPLEMENTED: the pairing card implements this over
// PairingStore.DeviceByTokenHash.
func (s *PairingService) VerifyDeviceToken(ctx context.Context, token string) (Device, error) {
	return Device{}, fmt.Errorf("auth: verify device token: %w", ErrNotImplemented)
}
