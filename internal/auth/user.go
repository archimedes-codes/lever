// Package auth — the users seam: User, UserStore and UserService.
//
// The users seam: the User type, the UserStore interface, and UserService,
// which provisions a user from a federated subject and reads one back.
//
// This is a NEW FILE and a NEW TYPE rather than an addition to pairing.go, for
// the two reasons device_reader.go's header already records: pairing.go is past
// AGENTS.md's 600-line tripwire — see
// docs/decisions/0005-device-token-scope.md, which records the split that landed
// with device-token scope as only partial — and the MintPairingCode signature
// change lands in it. A third subject bolted onto it would cost whoever reads it
// next.
//
// WHY UserService TAKES (issuerLabel, subject string) AND NEVER AN oidc.Identity.
// ARCHITECTURE.md's dependency rule states that internal/auth imports no package
// of ours. A future internal/oidc would import nothing of ours either, so an
// auth -> oidc edge would COMPILE — and it would still be the one edge the rule
// forbids. So the composition root maps a verified identity onto these two
// strings, and this package never sees the library. Do not import it here, and
// do not add a type that mirrors it: a mirror type would be the same coupling
// with an extra struct in the way.
//
// The interface is declared HERE, in the consuming package, for the reason
// PairingStore, TokenVerifier and DeviceReader are declared here: auth gains no
// import either way.
//
// THE METHOD NAMES MATCH *store.PG'S AND THE TYPES DO NOT, so the composition
// root maps between them. store.UpsertUser returns store.User while this
// interface demands auth.User — the same three fields, DIFFERENT TYPES — so
// *store.PG does NOT satisfy UserStore structurally and the build fails on it.
// cmd/lever therefore carries the userStoreAdapter that copies the row across,
// and it is the only package that may name both sides. If this interface ever
// grows a type from another package, change the interface here rather than
// adding an import.
package auth

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
)

// ErrUnusableSubject means the (issuerLabel, subject) pair cannot identify a
// human: one of the two is empty or blank.
//
// It is NOT defensive padding, and the reason is a silent failure in the schema
// rather than a hypothetical. oidc_issuer_label is NOT NULL with a DEFAULT of
// the empty string (0004_users_provisioning_and_sessions.sql), so an empty label
// does not error in the database — it DEDUPES. The upsert keys on
// (oidc_issuer_label, oidc_subject), so every providerless call would land on
// the SAME row and the first real login would inherit an account that already
// owns devices. That is the failure mode 0004's own header spends a page warning
// about, and the rejection has to happen before the statement because nothing
// downstream can see it.
//
// A subject is only ever the provider's `sub` claim, verbatim, so an empty one
// means the claim was missing rather than that a human exists under no name.
// The check is on the TRIMMED value while the value that reaches the store is
// the untrimmed one: a label of spaces is the same mistake as an empty one, and
// normalising the stored value would hand the provider back an identity in a
// different shape than it arrived.
//
// The sentinel is declared here, in the package that produces it, for the reason
// internal/store/store_errors.go gives: errors.Is matches by IDENTITY, so a
// mirror value in another package would never match. It is not exported by
// internal/store and must not be copied there.
var ErrUnusableSubject = errors.New("auth: issuer label and subject must both be non-empty")

// User is a human who has signed in to lever at least once.
//
// It is identity, not a credential: nothing in it authorises anything on its
// own, so its fields are safe to log. It deliberately carries no email and no
// display name (ADR 0001: `users` is id plus the federated subject and nothing
// else), and it carries no token, no token hash and no session id.
type User struct {
	// ID is the users.id primary key, a gen_random_uuid()::text.
	ID string
	// IssuerLabel is the configured namespace this subject is scoped under.
	// It is a label the operator chose, NOT the raw iss claim — the two diverge
	// across proxy re-hosting and trailing-slash drift, and 0004 keeps the raw
	// claim in an unkeyed audit column.
	IssuerLabel string
	// Subject is the provider's `sub` claim, verbatim and unmodified. Never
	// trim, case-fold or otherwise normalise it: RFC 7519 §4.1.2 makes `sub`
	// only locally unique per issuer, and the survey in
	// docs/research/oidc-subject-scoping.md found one IdP whose `sub` arrives in
	// different case, so normalising would split one human in two or merge two.
	Subject string
}

// String renders the user for logging. It exists so a user can never be logged
// as a raw struct that a future field could turn into a leak, and it carries
// identity only — never a subject that a caller might one day put a credential
// into. Device.String is the same shape for the same reason.
func (u User) String() string { return fmt.Sprintf("user %s (%s/%s)", u.ID, u.IssuerLabel, u.Subject) }

// UserStore is the persistence seam for users, declared in internal/auth — the
// package that consumes it, so auth gains no import.
//
// *store.PG does NOT satisfy it structurally, and the reason is worth stating
// because the method NAMES invite the opposite assumption: store.UpsertUser
// returns store.User where this interface demands auth.User, and store.UserByID
// returns (store.User, bool, error) where this demands (auth.User, bool, error).
// Same fields, different types, so the compiler rejects the assignment and
// cmd/lever's userStoreAdapter does the mapping. Nothing in this interface
// names a type from another package, which is the property that keeps auth a
// leaf — if that ever changes, change the interface here rather than adding an
// import.
//
// A minted pairing code may have no owner AT ALL, and that is a supported state
// rather than a gap: PairingStore.InsertPairingCode takes userID "" for "no
// owner", both owner columns are nullable, and an operator-run mintpair mints
// an ownerless code deliberately. Nothing in this interface has to know about
// that, but nothing here may assume a user exists on the other side of a
// device row either.
type UserStore interface {
	// UpsertUser returns the user whose (issuerLabel, subject) pair matches,
	// creating the row on first sight. It is ONE statement
	// (INSERT ... ON CONFLICT ... RETURNING id), so two concurrent first logins
	// cannot create two rows.
	//
	// It cannot miss by construction — it inserts or updates, so it either
	// returns an id or a real error — and so it has no found half.
	UpsertUser(ctx context.Context, issuerLabel, subject string) (User, error)

	// UserByID returns the user with the given id. found is false when no such
	// user exists — a bool rather than an error, for the same reason
	// internal/web may name neither pgx's ErrNoRows nor a store sentinel: the
	// consuming package cannot import either, so a miss has to arrive as a
	// value it can branch on.
	UserByID(ctx context.Context, id string) (user User, found bool, err error)
}

// UserService provisions and reads users. Nil store => ErrStoreUnavailable.
//
// It owns no SQL and maps no status code, like PairingService and DeviceService:
// it turns whatever the store reports into a User and a sentinel a caller
// branches on, and internal/server is the layer that assigns HTTP statuses.
//
// No secret is ever logged. What this type knows about a caller is an issuer
// label and a subject, both of which are identity rather than credentials; a
// session id or a device token never reaches it.
type UserService struct {
	store  UserStore
	logger *slog.Logger
}

// NewUserService builds the user service over its store. A nil logger falls back
// to slog.Default.
//
// A nil store is accepted rather than rejected, matching NewPairingService and
// NewDeviceService: a process must still boot with no database, and the nil
// becomes an ErrStoreUnavailable at the call rather than a nil-pointer
// dereference in a request goroutine.
func NewUserService(store UserStore, logger *slog.Logger) *UserService {
	if logger == nil {
		logger = slog.Default()
	}
	return &UserService{store: store, logger: logger}
}

// Provision returns the user for (issuerLabel, subject), creating it on first
// sight and returning the existing one on every login after.
//
// The pair is rejected as ErrUnusableSubject BEFORE the store is touched, for
// the reason ErrUnusableSubject's own doc gives: an empty label dedupes rather
// than erroring, so the database would answer the question wrongly instead of
// refusing it.
//
// Both strings are passed through byte for byte. The issuer label is the
// operator's configuration and the subject is the provider's claim; neither is
// trimmed, case-folded or length-checked here, because lever must hand back the
// identity it was given.
//
// A failed store call returns the store's error wrapped with %w and adds no
// label of its own — errors.Is matches by identity, and the only package that
// imports both sides is internal/server.
func (s *UserService) Provision(ctx context.Context, issuerLabel, subject string) (User, error) {
	if s.store == nil {
		return User{}, fmt.Errorf("auth: provision user: %w", ErrStoreUnavailable)
	}
	if strings.TrimSpace(issuerLabel) == "" || strings.TrimSpace(subject) == "" {
		// The pair is rejected as a pair. Neither half is named in the error,
		// because an error message is a log line and both halves are identity.
		return User{}, fmt.Errorf("auth: provision user: %w", ErrUnusableSubject)
	}

	user, err := s.store.UpsertUser(ctx, issuerLabel, subject)
	if err != nil {
		return User{}, fmt.Errorf("auth: provision user: %w", err)
	}

	// The subject is logged as identity, which is the same class as a device id
	// and a device name — nothing here is a credential.
	s.logger.Debug("provisioned user", "user_id", user.ID, "issuer_label", issuerLabel)
	return user, nil
}

// ByID returns the user with the given id. found is false when no such user
// exists, and that is not an error: a caller renders "no such user", not a 500.
//
// The id is the caller's own, taken from a session row rather than from a URL,
// so there is no ownership check to write here — the same reasoning
// DeviceService.Current documents.
func (s *UserService) ByID(ctx context.Context, id string) (User, bool, error) {
	if s.store == nil {
		return User{}, false, fmt.Errorf("auth: user by id: %w", ErrStoreUnavailable)
	}

	user, found, err := s.store.UserByID(ctx, id)
	if err != nil {
		return User{}, false, fmt.Errorf("auth: user by id %s: %w", id, err)
	}
	return user, found, nil
}
