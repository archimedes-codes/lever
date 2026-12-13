// Package web — the human session: the row a signed-in browser holds and the service that mints, reads and revokes it.
//
// The human session: the row a signed-in browser holds and the service that
// mints, reads and revokes it.
//
// The cookie that CARRIES the row is not here: it is a different subject with a
// different set of load-bearing facts, and it lives in session_cookie.go, which
// holds every place this package renders a Set-Cookie value.
//
// CONTEXT.md's Human session entry is the vocabulary this file is written
// against, and its _Avoid_ list is the reason nothing here is named after a
// device credential: a human session and a device token have different
// lifetimes, different revocation stories and different audiences.
//
// The three constraints this card rests on are enforced here and each is
// asserted by a test — SameSite=Lax and never Strict (the OIDC callback is a
// cross-site top-level GET), expiry enforced server-side rather than trusted to
// a client's clock, and regeneration at sign-in (see SignIn's doc for the
// honest record that no normative source names that transition).
//
// The persistence seam is declared at the bottom of this file, in the consuming
// package, on the pattern internal/auth's PairingStore and TokenVerifier
// already follow and ARCHITECTURE.md endorses: *store.PG satisfies SessionStore
// structurally, so web imports neither store nor auth.
package web

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"strings"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
)

// The sentinels a caller branches on. Every one is returned wrapped with %w, so
// errors.Is stays transparent through the layers above; none is ever compared by
// string.
var (
	// ErrNoSession means the presented session id does not authenticate: it is
	// unknown, malformed, or its expires_at has passed. The three are
	// deliberately INDISTINGUISHABLE, because expiry is enforced server-side and
	// must not become an oracle for which session ids are real.
	//
	// RequireHumanSession answers it with a 401 and a redirect to login.
	ErrNoSession = errors.New("web: no such session")

	// ErrStoreUnavailable means the operation could not be performed at all,
	// because no SessionStore was configured. It is deliberately NOT
	// ErrNotImplemented: the feature is implemented, the deployment has no
	// database, and those are different facts a caller must be able to tell
	// apart (503 versus 501).
	//
	// A nil store reaches here through NewSessionService, which accepts nil so a
	// process can still boot with no database.
	ErrStoreUnavailable = errors.New("web: session store is not configured")

	// ErrInsecureBaseURL means this deployment may not issue a session cookie:
	// the environment is production and LEVER_BASE_URL's scheme is not https.
	//
	// It is the unsafe-fail direction. Without it, an operator who sets
	// LEVER_BASE_URL to an empty string in prod gets a session cookie sent over
	// plaintext with no warning.
	ErrInsecureBaseURL = errors.New("web: LEVER_BASE_URL is not https in production")

	// ErrEmptyUserID means a sign-in was asked for with no user, which would
	// create a session row that authenticates a browser as nobody.
	ErrEmptyUserID = errors.New("web: no user id")
)

// sessionIDBytes is the entropy behind every session id. 32 bytes is 256 bits,
// well past gitea's documented >80-bit floor, so a session id needs no rate
// limit to be safe against guessing.
const sessionIDBytes = 32

// sessionIDHexChars is what those bytes look like on the wire: hex-encoded, not
// base64url. ADR 0003 decides this explicitly — internal/auth's mint() produces
// base64.RawURLEncoding for device tokens and pairing codes, and the session id
// must NOT be read as inheriting that encoding. Hex keeps the cookie value
// unambiguously a token of bytes for any reader that counts characters.
const sessionIDHexChars = sessionIDBytes * 2

// SessionCookieName is the cookie that carries a human session.
//
// It is deliberately NOT lever_token or lever_auth: the name must not read as a
// device credential, because it is not one. See CONTEXT.md's Human session
// entry.
const SessionCookieName = "lever_session"

// hostCookiePrefix is the __Host- prefix ASVS v4 V3.4.4 makes an L1
// requirement. It forbids Domain and forces Path=/, which is exactly the
// hardening this cookie already wants, and it costs nothing over https.
const hostCookiePrefix = "__Host-"

// SessionService mints, reads and revokes human sessions over a SessionStore.
//
// It is the only thing in this package that talks to the store, which is what
// keeps the middleware testable against a hand-written fake and keeps the
// persistence layer out of web's imports.
type SessionService struct {
	store  SessionStore
	cfg    SessionConfig
	logger *slog.Logger
}

// SessionConfig is what SessionService needs from configuration.
//
// These are PLAIN FIELDS rather than a *config.Config on purpose: web needs
// three values, a Config carries twenty, and a test that has to build a whole
// Config to exercise a session is a test that will not be written. cmd/lever
// maps cfg.BaseURL, cfg.SessionTTL and cfg.Env onto this once, at the
// composition root, where the mapping belongs.
type SessionConfig struct {
	// TTL is how long a session lives. It must be greater than zero: a zero or
	// negative TTL would mint a session that is already expired. It comes from
	// LEVER_SESSION_TTL.
	TTL time.Duration
	// BaseURL is the externally reachable URL of this instance, from
	// LEVER_BASE_URL. Its scheme decides whether the session cookie is Secure,
	// and its emptiness in production is refused outright.
	BaseURL string
	// Env is the deployment environment, config.EnvDev or config.EnvProd. It is
	// what makes the plaintext refusal prod-only rather than universal.
	Env string
}

// Option customises a SessionService beyond SessionConfig.
type Option func(*SessionService)

// WithLogger sets the logger the service writes to. A nil logger falls back to
// slog.Default, matching NewPairingService and NewDeviceService.
func WithLogger(logger *slog.Logger) Option {
	return func(s *SessionService) {
		if logger != nil {
			s.logger = logger
		}
	}
}

// WithBaseURL overrides the base URL the cookie's Secure attribute is derived
// from. It exists for the composition root and for tests; production wiring
// passes SessionConfig.BaseURL from LEVER_BASE_URL and needs no option.
func WithBaseURL(baseURL string) Option {
	return func(s *SessionService) { s.cfg.BaseURL = baseURL }
}

// WithEnv overrides the deployment environment. Production wiring passes
// SessionConfig.Env from LEVER_ENV and needs no option.
func WithEnv(env string) Option {
	return func(s *SessionService) { s.cfg.Env = env }
}

// NewSessionService builds a session service.
//
// A nil store is ACCEPTED, which is the tested decision this package makes: it
// matches NewPairingService and NewDeviceService, because a process must still
// boot with no database configured. The nil becomes ErrStoreUnavailable at the
// call rather than a nil-pointer dereference in a request goroutine, and
// RequireHumanSession turns that into a 503 — never a 401.
//
// A non-positive TTL is REJECTED instead, returning nil: that is not a
// deployment, it is a mis-wired composition root, and config.Load already
// refuses a zero LEVER_SESSION_TTL. This is the second gate, and it fails loudly
// at boot rather than minting sessions that are born expired.
func NewSessionService(store SessionStore, cfg SessionConfig, opts ...Option) *SessionService {
	if cfg.TTL <= 0 {
		return nil
	}
	svc := &SessionService{store: store, cfg: cfg, logger: slog.Default()}
	for _, opt := range opts {
		opt(svc)
	}
	return svc
}

// Human is the signed-in principal a request carries.
//
// IT CARRIES IDENTITY AND NOTHING THAT AUTHENTICATES, and the reason is a test
// rather than a preference: slog's JSON handler renders a struct attribute by
// its FIELDS, not through its String method, so a SessionID field on this type
// would be printed in plaintext by `logger.Info("signed in", "human", human)`
// whatever String says. AGENTS.md's "secrets are never logged" is then a
// property of every call site rather than of one careful one.
//
// A handler that needs to regenerate or revoke a session does not read it off
// this struct: it calls SessionService.SignOut with the id from the request, or
// the later card's callback re-mints through SignIn, which retires the caller's
// live sessions itself. The credential stays on the request and in the cookie.
type Human struct {
	// ID is the users.id of the signed-in human.
	ID string
}

// String renders the human for logging. It names the user and nothing else,
// because a session id is a live credential until it expires; the type carries
// no credential at all, so there is no field a future edit could turn into a
// leak without also failing TestHumanNeverLeaksTheSessionID.
func (h Human) String() string { return fmt.Sprintf("human %s", h.ID) }

// HumanFrom returns the human the RequireHumanSession middleware injected into
// ctx, if any. Handlers behind that middleware can rely on ok being true.
//
// The h.ID == "" guard mirrors auth.DeviceFrom's, and the reason it stays on a
// route in the protected group is recorded there and in
// internal/server/handlers_devices.go: a handler that silently proceeded with a
// zero Human would query for the empty user id and answer a question about a
// user that does not exist.
func HumanFrom(ctx context.Context) (Human, bool) {
	h, ok := ctx.Value(humanKey).(Human)
	if !ok || h.ID == "" {
		return Human{}, false
	}
	return h, true
}

// Store reports the persistence seam this service reads and writes, or nil when
// none is configured.
//
// It exists for the composition root, which must wire the same *store.PG into
// the router and into the session service: constructing the service with a nil
// store and then asking for its store would be how a deployment silently
// loses the database it just configured.
func (s *SessionService) Store() SessionStore {
	if s == nil {
		return nil
	}
	return s.store
}

// IsConfigured reports whether this service can check a session at all. The
// middleware uses it to answer 503 rather than reading the body of a request to
// discover that a collaborator is missing.
func (s *SessionService) IsConfigured() bool {
	return s != nil && s.store != nil
}

// SignIn mints a session for userID and returns its id.
//
// REGENERATION, AND WHY IT IS AN INFERENCE RATHER THAN A CITATION. Every id
// this service mints is fresh, and any live session the same user already held
// is retired: an id known before sign-in — including one a session-fixation
// attacker planted — does not authenticate afterwards.
// TestSignInRegeneratesTheSessionID proves it.
//
// The honest record: NO normative source names the anonymous-browser-to-session
// transition as a privilege change. ASVS V7.2.4 and V3.2.1 are about
// authenticating a user, not about transferring ownership of a session, and
// OWASP's "the session ID must be renewed or regenerated after any privilege
// level change" is a rule about privilege changes. Treating "anonymous browser
// that can mint pairing codes" as one is a REASONABLE INFERENCE, not a
// citation. gitea is the working precedent — it moves session data to a new
// session id so an id known before sign-in is never authenticated — and the
// transition here is at least as much of a privilege change as theirs.
//
// The id returned is the plaintext, which the caller writes to the cookie. The
// store receives its SHA-256 hash: the plaintext only ever needs to exist in
// the cookie and in this process for the duration of one request.
func (s *SessionService) SignIn(ctx context.Context, userID string) (string, error) {
	if !s.IsConfigured() {
		return "", fmt.Errorf("web: sign in: %w", ErrStoreUnavailable)
	}
	if err := s.checkDeployment(); err != nil {
		return "", err
	}
	if userID == "" {
		return "", fmt.Errorf("web: sign in: %w", ErrEmptyUserID)
	}

	sessionID, err := newSessionID()
	if err != nil {
		return "", err
	}

	// REGENERATION IS A DELETE, NOT AN ADOPTION. SignIn mints a fresh id and
	// retires any live session the same user already held, so an id known before
	// sign-in cannot authenticate afterwards. Without this step a browser that
	// signed in twice would hold two live rows and the pre-sign-in one would
	// still work — which is the session-fixation shape OWASP's regeneration rule
	// exists to close, and the shape gitea closes by moving the data to a new id.
	//
	// It is scoped to ONE user because a shared browser is the legitimate case:
	// a second human signing in on the same machine must not sign the first one
	// out. Cross-user isolation is the store's job — sessions.user_id is a foreign
	// key with ON DELETE CASCADE — and this package never enumerates sessions,
	// so there is no method here that could widen the blast radius.
	if err := s.store.DeleteSessionsForUser(ctx, userID); err != nil {
		return "", fmt.Errorf("web: retire prior sessions for user %s: %w", userID, err)
	}

	now := time.Now()
	expiresAt := now.Add(s.cfg.TTL)
	if err := s.store.InsertSession(ctx, sessionID, userID, expiresAt); err != nil {
		// %w and nothing else: the store's own sentinel has to survive into the
		// chain, and the id is NOT in the message because it is a live
		// credential until it expires.
		return "", fmt.Errorf("web: insert session for user %s: %w", userID, err)
	}

	// user_id only. The session id is never logged, at any level.
	s.logger.Debug("human signed in", "user_id", userID)
	return sessionID, nil
}

// Authenticate resolves a session id to the human holding it.
//
// An expired row and a row that never existed answer the SAME ErrNoSession, and
// the same zero Human, so a caller cannot use this to learn which session ids
// are real. That collapse is the point: expiry is enforced here rather than
// trusted to the browser's clock, and the enforcement must not become an oracle.
func (s *SessionService) Authenticate(ctx context.Context, sessionID string) (Human, error) {
	if !s.IsConfigured() {
		return Human{}, fmt.Errorf("web: authenticate: %w", ErrStoreUnavailable)
	}
	if err := s.checkDeployment(); err != nil {
		return Human{}, err
	}
	if !validSessionID(sessionID) {
		// Malformed on arrival, so there is nothing to look up: the same
		// not-found as an unknown id, answered without a database round trip.
		return Human{}, fmt.Errorf("web: authenticate: %w", ErrNoSession)
	}

	userID, found, err := s.store.SessionByID(ctx, sessionID)
	if err != nil {
		return Human{}, fmt.Errorf("web: session lookup: %w", err)
	}
	if !found {
		return Human{}, fmt.Errorf("web: authenticate: %w", ErrNoSession)
	}

	human := Human{ID: userID}
	s.logger.Debug("human session authenticated", "user_id", userID)
	return human, nil
}

// SignOut revokes a session by deleting its row.
//
// Revocation is a delete, which is CONTEXT.md's revocation story for a human
// session and the opposite of a device's stamp-and-keep Revoke. Signing out an
// id that is already gone is not an error: the caller asked for a state and the
// state holds.
func (s *SessionService) SignOut(ctx context.Context, sessionID string) error {
	if !s.IsConfigured() {
		return fmt.Errorf("web: sign out: %w", ErrStoreUnavailable)
	}
	if !validSessionID(sessionID) {
		return nil
	}

	if err := s.store.DeleteSession(ctx, sessionID); err != nil {
		return fmt.Errorf("web: delete session: %w", err)
	}
	s.logger.Debug("human signed out")
	return nil
}

// SweepExpired deletes lapsed rows and reports how many went. It is what keeps
// the sessions table from growing forever, and it runs on the interval
// LEVER_SESSION_SWEEP_INTERVAL names.
func (s *SessionService) SweepExpired(ctx context.Context, now time.Time) (int, error) {
	if !s.IsConfigured() {
		return 0, fmt.Errorf("web: sweep expired sessions: %w", ErrStoreUnavailable)
	}

	deleted, err := s.store.DeleteExpiredSessions(ctx, now)
	if err != nil {
		return 0, fmt.Errorf("web: sweep expired sessions: %w", err)
	}
	s.logger.Debug("swept expired sessions", "deleted", deleted)
	return deleted, nil
}

// TTLSeconds reports the session TTL in whole seconds, for the cookie's
// Max-Age.
//
// It exists because the OIDC callback mints a session cookie itself (the
// middleware only reads one), and Max-Age has to come from the same configured
// TTL the store enforces — an expired row is refused server-side regardless of
// what the browser does with its cookie, so the cookie's window is an
// optimisation and never a source of truth.
//
// A TTL under one second reports 0, and the caller floors it: SessionCookieHeader
// never renders a Max-Age of zero, because http.Cookie.String() would then omit
// the attribute and hand the browser an unbounded cookie.
func (s *SessionService) TTLSeconds() int {
	if s == nil {
		return 0
	}
	return int(s.cfg.TTL / time.Second)
}

// checkDeployment reports whether this service may issue a session at all, and
// is the prod-only plaintext refusal.
//
// The unsafe-fail direction, stated plainly: LEVER_BASE_URL defaults to
// http://localhost:8080, so a default boot is http and Secure is correctly
// absent — but an operator who sets it to an empty string in production would
// otherwise get a session cookie sent over plaintext with no warning. Dev keeps
// working; prod refuses, loudly, with a Warn naming the key.
func (s *SessionService) checkDeployment() error {
	if s == nil || !s.isProd() || baseURLIsSecure(s.cfg.BaseURL) {
		return nil
	}

	// The key is named because an operator has to be able to find it, and
	// nothing else is logged: not the base URL, not the id.
	s.logger.Warn("refusing to issue a session cookie: LEVER_BASE_URL is not https in production",
		"key", "LEVER_BASE_URL", "env", s.cfg.Env)
	return fmt.Errorf("web: sign-in is unavailable: %w", ErrInsecureBaseURL)
}

// isProd reports whether this service runs in the production environment.
func (s *SessionService) isProd() bool { return s.cfg.Env == config.EnvProd }

// baseURLIsSecure reports whether a base URL's scheme is https, which is the
// only case a Secure cookie is set. An unparsable or empty URL is NOT secure:
// the safe direction is to omit the attribute rather than to claim a protection
// that cannot be verified.
func baseURLIsSecure(baseURL string) bool {
	u, err := url.Parse(baseURL)
	if err != nil {
		return false
	}
	return strings.EqualFold(u.Scheme, "https")
}

// newSessionID mints a session id: 32 random bytes from crypto/rand,
// hex-encoded. crypto/rand.Read has never returned an error since Go 1.24 made
// it infallible in practice, but a failed read here would mean no entropy, so
// the error is returned rather than ignored — a session minted from weak
// randomness is worse than no session.
func newSessionID() (string, error) {
	buf := make([]byte, sessionIDBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("web: generate session id: %w", err)
	}
	return hex.EncodeToString(buf), nil
}

// validSessionID reports whether s could be a session id this service minted:
// sessionIDHexChars lowercase hex characters and nothing else.
//
// It is a shape check, not a credential check — nothing here compares a
// credential, so there is no constant-time comparison to write. A malformed id
// is answered as ErrNoSession by Authenticate, the same as an unknown one, so
// the check cannot become an oracle either.
func validSessionID(s string) bool {
	if len(s) != sessionIDHexChars {
		return false
	}
	for _, r := range s {
		isHex := r >= '0' && r <= '9' || r >= 'a' && r <= 'f'
		if !isHex {
			return false
		}
	}
	return true
}

// SessionStore is the persistence seam, declared where it is consumed.
//
// *store.PG satisfies it structurally, so internal/web imports neither store
// nor auth: the approved graph is web → {oidc, config} and never web → auth,
// never web → store. Declaring the interface here is the pattern internal/auth's
// PairingStore and TokenVerifier already follow, and ARCHITECTURE.md endorses it.
//
// THE METHODS TAKE AND RETURN PLAIN VALUES, and that is the design rather than a
// tidiness preference: the persistence layer must satisfy this interface without
// importing web, so nothing here names a type from either side.
//
// TWO CONTRACTS THE IMPLEMENTATION OWES THIS PACKAGE, both of which a caller
// branches on:
//
//   - SessionByID must NOT return an expired row. Expiry is enforced
//     server-side rather than trusted to a client's clock, and the enforcement
//     happens in that query's expires_at predicate: an expired row answers
//     found == false, exactly as a row that never existed does. That
//     indistinguishability is the acceptance criterion, and it lives here rather
//     than in a comparison above the store.
//   - The session id passed to InsertSession is the PLAINTEXT, and the
//     implementation stores its SHA-256 hash in sessions.id_hash. AGENTS.md's
//     "hash tokens before storing" is satisfied for the third credential class
//     in this tree this way: the cookie carries the plaintext, the column stores
//     the hash, and the lookup is by hash.
type SessionStore interface {
	// InsertSession stores a session for userID, expiring at expiresAt.
	InsertSession(ctx context.Context, sessionID, userID string, expiresAt time.Time) error
	// SessionByID resolves a session id to its owner. An unknown id and an
	// expired id are both found == false.
	SessionByID(ctx context.Context, sessionID string) (userID string, found bool, err error)
	// DeleteSession revokes a session by removing its row.
	DeleteSession(ctx context.Context, sessionID string) error
	// DeleteSessionsForUser revokes every live session one human holds. SignIn
	// calls it so a sign-in REGENERATES rather than adds: an id known before
	// sign-in must not authenticate afterwards.
	//
	// It is scoped to one user on purpose. A shared browser is a legitimate case,
	// so signing in as a second human must not sign the first one out, and a
	// method that could name every session in the table would be a way to sign
	// the whole population out by accident.
	DeleteSessionsForUser(ctx context.Context, userID string) error
	// DeleteExpiredSessions removes every lapsed row and reports how many went.
	DeleteExpiredSessions(ctx context.Context, now time.Time) (int, error)
}
