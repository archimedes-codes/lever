// Package auth — the pairing orchestrator: PairingService over the PairingStore seam.
//
// PairingService, the orchestrating layer over PairingStore: it mints pairing
// codes, claims them for devices, revokes devices, and verifies device tokens.
//
// ## SPLIT OUT OF internal/auth/pairing.go
//
// These symbols used to live in pairing.go and moved here, because pairing.go
// had become two subjects: the credential primitives (HashToken, TokenMatches,
// constantTimeEqual, NewDeviceToken, NewPairingCode, mint, the token prefixes,
// the sentinels, Device, DeviceFrom, the context key) and this orchestrator.
// AGENTS.md puts a file's breakpoint at 600 lines and says a file about to grow
// past it is split in the same commit that grows it — pairing.go had been
// carried over the line by three runs and this is the card that split it.
//
// Nothing was renamed and no signature changed. A move inside one package is
// not a rename, so no caller outside internal/auth had to change at all, which
// is the property that made the move safe to review.
//
// ## PairingStore DOES NOT MOVE — it stays in pairing.go
//
// PairingStore is the seam the persistence layer satisfies structurally, and it
// belongs beside TokenVerifier and the sentinel errors it wraps: those three
// are one subject, the boundary's vocabulary. Moving the interface to this file
// would split that vocabulary across two files, which is exactly the
// accumulation this split exists to undo. Do not "move it back" for symmetry.
//
// VerifyDeviceTokenWithScope likewise stays in scope.go: it landed with the
// device-token scope work, it has its own file, and moving it here would undo a
// split this change is not asking to revisit. VerifyDeviceToken delegating to
// it is fine inside one package.
//
// ## The two in-tree precedents for this seam
//
// scope.go is the worked example inside internal/auth: one subject pulled out
// into its own file with the primitives file left behind. internal/store is the
// pattern at package scale — store.go holds the interface while
// store_pairing.go, store_devices.go and store_users.go hold the subjects. Both
// rest on the same rule this file follows: depend on the METHOD, not the type.
package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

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

// NormaliseScope substitutes the default scope for "" and validates everything
// else.
//
// IT IS EXPORTED FOR THE MINT TOOL'S FLAG LAYER — internal/cmd/mintpair passes a
// -scope value through it so the operator is told about a bad flag before the tool
// dials a database — and it is otherwise the mint's job rather than the store's:
// the mint is the layer that receives a scope from a trusted caller, and the
// persistence layer that merely stores it must not grow a second opinion about
// what a scope may be. THE MINT IS THE LAYER THAT VALIDATES AND THE STORE IS NOT:
// InsertPairingCode stores whatever it is handed, and a flag layer that had to
// restate this rule would be a second implementation to keep in step.
//
// "" MEANS "THE DEFAULT" AND IS A SUBSTITUTION, NOT A REJECTION. That is the whole
// reason no existing caller breaks and no existing device is affected: every
// MintPairingCode call that predates the parameter passes nothing for it, and
// ScopeDevice is what the claim would have written anyway. It cannot be left as
// "": a device must never be born scope-less, because ScopeSet.Covers is exact
// and an empty candidate covers nothing — so a device holding "" authenticates
// and is 403'd on every protected route, while passing the entire test suite on
// the way there.
//
// # THE RULE IS "ONE NON-BLANK TOKEN", AND IT IS DELIBERATELY NOT A SHAPE CHECK
//
// Everything else must contain no whitespace and no control characters. There is no
// `resource:action` requirement and no allowlist. FIVE future members of this
// vocabulary are named across two ADRs — 0005 names THREE, `devices:read`,
// `devices:revoke` and `notifications:write` (0005-device-token-scope.md:90 and
// :216), and 0006 adds TWO, `settings:read` and `settings:write`
// (0006-settings-sync.md:153 and :259) — and the argument against pinning them in
// a second place is the one 0009_notification_queue.sql gives for refusing a
// `CHECK` on `kind` rather than on `status` (:161-167): a list of known members is
// "a SECOND place to update when a THIRD KIND LANDS". That reason is NOT that
// 0009 shuns a CHECK on a growing enum in general — it SHIPS one, on `status`
// (:360) — but a scope is an external vocabulary a later card is expected to
// extend, the same ground as `kind`. Enforcing the colon here would be the same
// mistake in Go. ADR 0014 carries the correction this passage used to contradict:
// it records that no source in the tree says SIX, and that neither the three nor
// the five is what 0005 alone says (0014:120-124).
//
// A SPACE IS REFUSED RATHER THAN SPLIT, because a scope value is stored whole in
// one text column and Device.Scope is ONE string that nothing in the tree ever
// splits: "lever:device lever:sync" would be two RFC 6749 §3.3 members in one
// column, unrepresentable, and — the finding the research probe measured — covered
// by nothing at all, since Covers compares the whole string. Control characters
// are refused for the same reason sanitizeDeviceName strips them: a CR or a DEL
// must not reach a log record, and unlike a name there is no cleaning to do here
// because a scope is a policy value the caller chose rather than free text.
//
// THE ERROR NEVER ECHOES THE REJECTED VALUE, in the same voice
// sanitizeDeviceName's uses: a caller that sends a hostile scope should not be able
// to smuggle its own text back through a log line. Callers branch on ErrInvalidScope
// with errors.Is, which is why it is a sentinel rather than a formatted message.
//
// THERE ARE TWO REJECTION ARMS AND NO THIRD "BLANK" ONE, on purpose. A fourth arm
// reading strings.TrimSpace(scope) == "" — which this function carried and which
// refused with "auth: scope is empty" — was unreachable: strings.TrimSpace is
// defined in terms of unicode.IsSpace, so every character it would strip has
// already been refused by the whitespace arm above, and a non-empty string that
// passes both arms cannot trim to empty. An exhaustive probe over every rune in
// U+0000–U+2FFF found no input that reached it. Do not add it back.
func NormaliseScope(scope string) (string, error) {
	if scope == "" {
		return ScopeDevice, nil
	}
	if strings.ContainsFunc(scope, unicode.IsSpace) {
		return "", fmt.Errorf("auth: scope must be one token: %w", ErrInvalidScope)
	}
	if strings.ContainsFunc(scope, unicode.IsControl) {
		return "", fmt.Errorf("auth: scope must not contain control characters: %w", ErrInvalidScope)
	}
	return scope, nil
}

// MintPairingCode creates a one-time pairing code for a new device named
// deviceName, owned by userID, carrying scope, and returns the plaintext code to
// display in Archimedes. Only its HashToken form is ever stored; the code is
// claimable for PairingCodeTTL and yields exactly one device.
//
// ARGUMENT ORDER IS BINDING: (ctx, userID, deviceName, scope string). userID goes
// second, immediately after ctx, to match PairingStore.InsertPairingCode's
// binding order, and scope is LAST so appending it reorders nothing that was
// already in place. FOUR parameters after ctx are strings now rather than three,
// so a reordering here would NOT fail to compile: the store would receive the
// device name where the owner belongs and "" where the code hash belongs. Do not
// "tidy" this into alphabetical or by-importance order; the order is an interface
// fact.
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
// scope is supplied here for the same reason deviceName is: it is a POLICY INPUT
// from the trusted caller, and the claim has no other way to receive it — nothing
// inside the claim transaction could produce one. The claim copies it verbatim
// onto the device row it creates. "" is THE DEFAULT rather than "no scope":
// NormaliseScope substitutes ScopeDevice for it, because a device must never be
// born scope-less and an empty scope covers nothing. That substitution is the
// reason every caller that predates the parameter keeps working unchanged.
//
// A scope is validated BEFORE the code is generated, so a rejected one costs no
// randomness and no database round trip, and the store is never told about it.
//
// The returned code is the only copy that exists. It is shown once, is never
// logged, and cannot be recovered from the database.
func (s *PairingService) MintPairingCode(ctx context.Context, userID, deviceName, scope string) (string, error) {
	if s.store == nil {
		return "", fmt.Errorf("auth: mint pairing code: %w", ErrStoreUnavailable)
	}

	name, err := sanitizeDeviceName(deviceName)
	if err != nil {
		return "", fmt.Errorf("auth: device name: %w", err)
	}

	// Before the code exists, so a rejected scope costs no randomness and no
	// round trip. NormaliseScope substitutes ScopeDevice for "" and refuses
	// anything else that is not one non-blank token.
	scope, err = NormaliseScope(scope)
	if err != nil {
		return "", fmt.Errorf("auth: scope: %w", err)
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
		ctx, userID, HashToken(code), name, scope, time.Now().Add(PairingCodeTTL),
	); err != nil {
		return "", fmt.Errorf("auth: store pairing code: %w", err)
	}

	s.logger.Debug("minted pairing code", "device_name", name, "scope", scope, "ttl", PairingCodeTTL.String())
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
