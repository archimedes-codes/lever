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
// changes that took the seam landed there. A third subject bolted onto it would
// cost whoever reads it next.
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
// interface demands auth.User — FIELD-FOR-FIELD IDENTICAL (ID, IssuerLabel,
// Subject, Email, EmailVerified), DIFFERENT TYPES — so *store.PG does NOT satisfy
// UserStore structurally and the build fails on it. cmd/lever therefore carries
// the userStoreAdapter that copies the row across, and it is the only package that
// may name both sides. If this interface ever grows a type from another package,
// change the interface here rather than adding an import.
//
// The address widening made that mapping wider rather than adding a new kind of
// problem: userStoreAdapter's literal is now the ONE place in the chain that
// dereferences a nullable boolean (`row.EmailVerified != nil &&
// *row.EmailVerified`), because store's row keeps the *bool the column's
// nullability demands and auth's User does not.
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
// IT IS IDENTITY AND ONE ADDRESS, AND NOTHING IN IT AUTHORISES ANYTHING ON ITS
// OWN — which is NOT the same claim as "safe to log", and the difference arrived
// with the address. An issuer label and a `sub` are identity; an email address is
// personal data. String below is the rendering a caller may log and it carries no
// address, deliberately, and UserService.Provision's debug line does not either:
// that call runs at Debug, which Makefile's run target enables, so an address
// there is PII in a log on every login.
//
// It carries no display name (the half of ADR 0001's minimal-`users` decision that
// stands) and no token, no token hash and no session id.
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
	// Email is the OIDC `email` claim of record, or nil when the provider sent
	// none. It is what lever notifies.
	//
	// IT IS A POINTER AND THE NIL IS A FACT, NOT A MISSING VALUE: OIDC Core §5.1
	// makes the claim optional, under `scope=openid` alone no major provider sends
	// it, and users.email's NULL is "this provider sent no claim". A pointer to the
	// empty string is a different statement and no query in the tree can tell the
	// two apart, so nothing in this package may collapse one into the other.
	//
	// Provision bounds its length at maxEmailBytes and rejects the rest as
	// ErrUnusableSubject; internal/oidc does not, because the bound is this
	// package's policy rather than the claim boundary's.
	Email *string
	// EmailVerified is the `email_verified` claim, normalised once at the claim
	// boundary by internal/oidc's stringAsBool and never re-normalised here.
	//
	// false covers both "the provider said false" and "the provider said nothing",
	// and NOTHING IN THIS PACKAGE BRANCHES ON IT. It is a delivery fact, not a
	// login fact: refusing a login over it would have to arrive as the callback's
	// indistinguishable failure response, which would leak which humans have
	// verified addresses. ADR 0008 records where the gate lives and why.
	EmailVerified bool
}

// String renders the user for logging. It exists so a user can never be logged
// as a raw struct that a future field could turn into a leak, and it carries
// identity only — never a subject that a caller might one day put a credential
// into. Device.String is the same shape for the same reason.
//
// IT CARRIES NO EMAIL ADDRESS, AND THAT CLAUSE IS LOAD-BEARING RATHER THAN
// ACCIDENTAL. User grew an Email field, and rendering it here would put personal
// data in every log line that names a user — including the ones a caller writes
// without thinking, which is the class of line this method exists to make safe.
func (u User) String() string { return fmt.Sprintf("user %s (%s/%s)", u.ID, u.IssuerLabel, u.Subject) }

// UserStore is the persistence seam for users, declared in internal/auth — the
// package that consumes it, so auth gains no import.
//
// *store.PG does NOT satisfy it structurally, and the reason is worth stating
// because the method NAMES invite the opposite assumption: store.UpsertUser
// returns store.User where this interface demands auth.User, and store.UserByID
// returns (store.User, bool, error) where this demands (auth.User, bool, error).
// Same fields under different type names, so the compiler rejects the assignment
// and cmd/lever's userStoreAdapter does the mapping. Nothing in this interface
// names a type from another package, which is the property that keeps auth a
// leaf — if that ever changes, change the interface here rather than adding an
// import. (*string and bool are plain types, so the address widening cost this
// interface no import either.)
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
	// email is nil when the provider sent no `email` claim and emailVerified is the
	// normalised `email_verified` claim. Both are refreshed on a repeat login, so a
	// human who changed address at their provider gets the new one on their next
	// login.
	//
	// THE FOUR ARGUMENTS AFTER ctx ARE A HAZARD AND IT IS STATED RATHER THAN
	// HIDDEN: three of them are strings and the compiler cannot tell a swapped pair
	// apart. UpsertUser(ctx, label, email, subject) builds. The data-level proof is
	// internal/store's TestUpsertUserBindsLabelThenSubject, which reads all three
	// columns back out of the row; this package's own fake records all four so a
	// swap in the SERVICE's forwarding shows up without a database.
	//
	// It cannot miss by construction — it inserts or updates, so it either
	// returns an id or a real error — and so it has no found half.
	UpsertUser(ctx context.Context, issuerLabel, subject string, email *string, emailVerified bool) (User, error)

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

// maxEmailBytes bounds the `email` claim before it reaches the database.
//
// 320 is RFC 5321 §4.5.3.1's limit on a forward address plus headroom: that section
// caps a forward path at 60 characters and the general address at 254 octets for the
// path, and a provider that sends more than this is not sending an address. The
// shape follows auth/pairing.go's MaxDeviceNameLength, which caps a
// human-supplied device name in runes.
//
// SOMETHING HAD TO BOUND IT, AND NOTHING ELSE IN THE TREE DID. flow.go's
// maxTokenResponseBytes (1 MiB) bounds the token RESPONSE rather than any one claim,
// so a provider could send a multi-megabyte `email` and it would land in
// users.email. internal/oidc deliberately does not cap it: that package is the claim
// boundary and a length policy is the writer's, so the bound lives here — and here
// is the only place it exists.
//
// It is a constant beside its use rather than a LEVER_ variable for the reason
// handlers_settings.go gives for maxSettingsBytes: nothing branches on the value, so
// a knob would buy configurability for a number no decision reads. AGENTS.md's
// "no new LEVER_ variable" rule points the same way.
const maxEmailBytes = 320

// Provision returns the user for (issuerLabel, subject), creating it on first
// sight and returning the existing one on every login after.
//
// The pair is rejected as ErrUnusableSubject BEFORE the store is touched, for
// the reason ErrUnusableSubject's own doc gives: an empty label dedupes rather
// than erroring, so the database would answer the question wrongly instead of
// refusing it.
//
// The two identity strings are passed through byte for byte. The issuer label is
// the operator's configuration and the subject is the provider's claim; neither is
// trimmed, case-folded or length-checked here, because lever must hand back the
// identity it was given.
//
// THE ADDRESS IS THE ONE FIELD THAT IS BOUNDED, AND THE SENTINEL IS THE EXISTING
// ONE. An over-long email is rejected as ErrUnusableSubject rather than as a new
// sentinel: "this identity is not usable" is already what that value means, and a
// second sentinel for the same fact would give a caller two things to branch on
// for one answer. The rejection names neither half, for the reason
// TestErrUnusableSubjectNamesNeitherHalf pins — and an address is the one value
// here that is closer to personal data than the label and the subject are.
//
// A nil email is passed through as nil, never as a pointer to "". users.email's
// NULL is "the provider sent no claim" and collapsing the two would make the
// delivery lookup hand an empty `To:` to the notifier.
//
// A failed store call returns the store's error wrapped with %w and adds no
// label of its own — errors.Is matches by identity, and the only package that
// imports both sides is internal/server.
func (s *UserService) Provision(ctx context.Context, issuerLabel, subject string, email *string, emailVerified bool) (User, error) {
	if s.store == nil {
		return User{}, fmt.Errorf("auth: provision user: %w", ErrStoreUnavailable)
	}
	if strings.TrimSpace(issuerLabel) == "" || strings.TrimSpace(subject) == "" {
		// The pair is rejected as a pair. Neither half is named in the error,
		// because an error message is a log line and both halves are identity.
		return User{}, fmt.Errorf("auth: provision user: %w", ErrUnusableSubject)
	}
	if email != nil && len(*email) > maxEmailBytes {
		// The length is the fact, and it is reported as a LENGTH rather than as the
		// value: an error message is a log line and this is the one field on the
		// writer path that is personal data rather than identity.
		return User{}, fmt.Errorf("auth: provision user: %w", ErrUnusableSubject)
	}

	user, err := s.store.UpsertUser(ctx, issuerLabel, subject, email, emailVerified)
	if err != nil {
		return User{}, fmt.Errorf("auth: provision user: %w", err)
	}

	// The subject is logged as identity, which is the same class as a device id
	// and a device name — nothing here is a credential.
	//
	// THE ADDRESS IS NOT ADDED TO THIS LINE, AND THAT IS A DECISION A READER
	// SHOULD NOT HAVE TO RE-DERIVE. It is the one log call on the writer path, it
	// runs at Debug which Makefile's run target enables, and an address in it would
	// be personal data in a debug log on every login. AGENTS.md's rule is about
	// secrets and an address is not one, which is exactly why it is pinned by a
	// test (TestProvisionLogsNoAddress) rather than left to review.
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
