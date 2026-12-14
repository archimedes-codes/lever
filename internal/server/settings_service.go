// Package server — the settings collaborator: one user's sealed document, opened
// and written by a type that holds the store and the cipher TOGETHER, so a handler
// never holds a plaintext byte.
//
// WHY THIS IS A SEPARATE FILE AND NOT A SEPARATE PACKAGE. The subject is
// "seal, open and canonicalise", and the two halves of it move for different
// reasons: this file changes when the at-rest story or the convergence rule
// changes, and handlers_settings.go changes when the wire shape or the status
// taxonomy changes. internal/server splits the same way everywhere else —
// routes.go registers, scope_resolver.go declares the table, handlers_<feature>.go
// answers — and a 645-line file holding three subjects crossed AGENTS.md's
// 600-line breakpoint, which says a file that crosses it gets SPLIT rather than
// appended to.
//
// WHY NOT AN INTERFACE — AND THEN WHY ONE ANYWAY. server.Deps' feature fields are
// concrete pointers on purpose ("so the nil the handler tests for can only ever be
// a real nil"), and internal/server may import internal/store, so the seam an
// interface would bind to the STORE is the seam a package that may NOT import
// another needs. That argument still holds for the store, and the type below still
// holds *store.PG directly.
//
// What changed is the collaborator's own seam, and it changed because the concrete
// field could not be driven through the arms the plan names. Deps.Settings is now a
// SettingsStore interface with exactly one implementation, *SettingsService; the
// nil the handler tests for is still a real nil, because NewSettingsService returns
// an untyped nil for either half. See SettingsStore's doc for the two workarounds a
// concrete field forces and why neither is acceptable.
//
// WHAT LIVES IN THE SIBLING FILE: the two handlers, the two response bodies, the
// degrade order and the client-visible messages. The If-Match parsing lives HERE,
// because it is the wire half of the same compare-and-swap this file's Put
// implements.
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/archimedes-codes/lever/internal/settings"
	"github.com/archimedes-codes/lever/internal/store"
)

// SettingsStore is the collaborator the two /v1/settings routes reach: one user's
// sealed document, read and written under a compare-and-swap whose validator is
// the document's version.
//
// WHY THIS IS AN INTERFACE WHEN Deps' OTHER feature fields are concrete pointers.
// Pairing and Devices are concrete "so the nil the handler tests for can only ever
// be a real nil", and that property is KEPT here — NewSettingsService returns an
// untyped nil for both of its halves, so a deployment with no database or no
// LEVER_SETTINGS_MASTER_KEY holds a real nil in this field and the handler's first
// statement answers 503.
//
// What the interface buys is the arms a real service cannot reach from a unit test:
// a stale CAS (412), an undecryptable row (500), a store failure after
// authentication (500, and never a 401 — which would blame the device for our
// outage). Every one of those is a status the plan names, and every one of them is
// unreachable over a poolless *store.PG, which answers store.ErrDisabled for both
// statements. The two workarounds a concrete field forces were measured rather than
// assumed: embedding does not help, because Deps.Settings is a *SettingsService
// and a struct that embeds it is a DIFFERENT type; and a test-only setter on the
// production type would put a back door in the package that ships.
//
// THERE IS EXACTLY ONE IMPLEMENTATION, *SettingsService, and it is the one the
// routes use. Do NOT add a second: the seam exists so a test can drive the arms
// above, not because a second production store is foreseeable.
//
// The method set is the collaborator's whole surface, and both methods keep the
// plaintext off every type a handler might log: Get opens and hands the document
// straight to the caller, and Put seals before the store sees anything. See
// SettingsService's doc for why that placement is a decision rather than tidiness.
type SettingsStore interface {
	// Get returns the caller's document, opened, with its version. opened is
	// false when the user has never pushed, which is a miss and not an error.
	Get(ctx context.Context, userID string) (doc json.RawMessage, version int64, updatedAt time.Time, opened bool, err error)
	// Put canonicalises, seals and writes, and returns the version the row landed
	// at. A stale expectedVersion is store.ErrSettingsConflict, which the handler
	// answers 412 with nothing written.
	Put(ctx context.Context, userID string, expectedVersion int64, document json.RawMessage) (version int64, updatedAt time.Time, err error)
}

// SettingsService is the ONE implementation of SettingsStore: one user's document,
// sealed and opened. It holds the store and the cipher TOGETHER, so a handler never
// sees a plaintext byte.
//
// WHY IT IS STILL A CONCRETE STRUCT. The interface is on Deps.Settings, not here:
// this type is the production implementation and the only one that will ever exist,
// and making it an interface would cost a second type and buy nothing. The two nil
// causes (no database, no master key) are the two facts SettingsStore's doc names,
// and NewSettingsService below is what turns either into a real nil.
//
// WHY IT NAMES *store.PG DIRECTLY RATHER THAN A NARROWER INTERFACE.
// internal/server ALREADY imports internal/store (Deps.Store is a store.Store), so
// a store interface here would cost a second type and buy nothing: there is no
// second implementation to write, and the three settings statements live on *store.PG
// rather than on the four-method store.Store interface. The seam an interface would
// bind is the seam a package that may NOT import another needs, and internal/server
// may. (The collaborator seam above is a different question with a different answer:
// Deps.Settings is an interface because a concrete field cannot be driven through
// the 412, 500 and undecryptable arms from a unit test — see SettingsStore's doc.)
type SettingsService struct {
	// pg is the store the three settings statements run against.
	pg *store.PG
	// cipher seals and opens. Non-nil whenever the service is non-nil: both are
	// built together or neither is.
	cipher *settings.Service
}

// NewSettingsService pairs the store with the cipher, or returns nil when either
// half is missing.
//
// IT RETURNS NIL FOR EITHER HALF, and that is the constructor's whole job rather
// than a convenience. Two functions decide availability and that is correct
// rather than redundant: cmd/lever's buildSettings decides "is there a key", and
// this decides "are there both halves" — nothing else can produce a non-nil
// *SettingsService, so this collapse is the only one above cmd/lever. Do NOT
// "simplify" by moving the key check in here: buildSettings' acceptance criterion
// is that IT returns nil with no key, and a keyless deployment has to be a nil
// at both layers rather than only at this one.
func NewSettingsService(pg *store.PG, cipher *settings.Service) *SettingsService {
	if pg == nil || cipher == nil {
		return nil
	}
	return &SettingsService{pg: pg, cipher: cipher}
}

// Get returns the caller's document, opened, with its version. opened is false
// when the user has never pushed.
//
// THE OPEN HAPPENS IN HERE and the plaintext goes from this call straight to a
// response writer, which is the property that keeps it off every type a handler
// might log (the placement decision the file header of handlers_settings.go
// records). A handler that called pg and cipher itself would hold the plaintext
// in a local between two calls — workable, but one careless log line away from
// being a leak, and the sweep in settings_log_test.go would be checking a shape
// this function exists to make impossible.
//
// A miss is a bool and not an error, for the reason store.ReadUserSettings states:
// "a user with no document" is the state a first push arrives in, not a failure,
// and the route answers 404 for it with a message naming the create-if-absent
// rule.
//
// err wraps settings.ErrUndecryptable when a row cannot be opened, and the
// handler answers 500 for it: a key change or a corrupt value is a server-side
// fact and never a client error.
func (s *SettingsService) Get(ctx context.Context, userID string) (doc json.RawMessage, version int64, updatedAt time.Time, opened bool, err error) {
	view, found, err := s.pg.ReadUserSettings(ctx, userID)
	if err != nil || !found {
		return nil, 0, time.Time{}, found, err
	}

	plaintext, err := s.cipher.Open(ctx, userID, view.Document)
	if err != nil {
		// view.Document is deliberately not named in the wrap: the value is the
		// one this file exists to keep out of an error's text.
		return nil, 0, time.Time{}, false, err
	}
	return json.RawMessage(plaintext), view.Version, view.UpdatedAt, true, nil
}

// Put canonicalises, seals and writes. It returns the new version.
//
// THE CANONICALISATION IS HERE, NOT IN THE HANDLER, and the handler's statement
// order must not be allowed to imply otherwise. This method takes the body the
// handler read, unmarshals it into `any`, marshals it back out, and seals THOSE
// bytes. encoding/json sorts map keys RECURSIVELY on Marshal, so two devices
// pushing the same settings in different key order produce byte-identical
// canonical plaintext — and therefore byte-identical DECIPHERED documents on the
// far side, which is the property the card's done-when is about.
//
// WITHOUT THIS STEP NOTHING IN THE SYSTEM CANONICALISES, and the two arguments a
// future reader will reach for both fail:
//
//   - "jsonb normalises" does not apply. user_settings.settings holds an opaque
//     JSON *string*, which has no key order to reorder; the column's own
//     normalisation operates on the string's escaping, not on any document
//     inside it.
//   - "encryption will make them agree" is the opposite of true: a fresh nonce
//     per Seal makes the ciphertext non-deterministic BY CONSTRUCTION, so two
//     identical documents seal to two different values.
//
// So the convergence has to be earned before the seal, and this is the only layer
// above the cipher that can earn it.
//
// expectedVersion 0 is the first push: the store's create-if-absent half inserts
// at version 1. A stale expectedVersion is store.ErrSettingsConflict, which the
// handler answers 412 — nothing is written, and the stored document is
// byte-unchanged because the CAS's WHERE clause refuses the statement.
func (s *SettingsService) Put(ctx context.Context, userID string, expectedVersion int64, document json.RawMessage) (int64, time.Time, error) {
	var canonicalised any
	if err := json.Unmarshal(document, &canonicalised); err != nil {
		return 0, time.Time{}, fmt.Errorf("settings: canonicalise: %w", err)
	}
	canonical, err := json.Marshal(canonicalised)
	if err != nil {
		// encoding/json cannot fail to marshal a value it just unmarshalled
		// into any; %w and not %v keeps errors.Is transparent per AGENTS.md.
		return 0, time.Time{}, fmt.Errorf("settings: canonicalise: %w", err)
	}

	sealed, err := s.cipher.Seal(ctx, userID, canonical)
	if err != nil {
		// The plaintext is deliberately NOT in the wrap: this error's text can
		// reach a log line, and the document is the one value that must not.
		return 0, time.Time{}, err
	}

	return s.pg.WriteUserSettings(ctx, userID, expectedVersion, sealed)
}

// settingsIfMatch parses If-Match into the version to compare against.
//
// THE ACCEPTED FORM IS EXACTLY ONE THING: an optional bare integer, or the same
// integer quoted at BOTH ends. Both spellings because a client is allowed either
// (RFC 9110 §12.3 puts an entity tag in quotes, so a quoted tag is the canonical
// form and a bare number is the lenient one), and because refusing the bare
// spelling would make the wire format a trap for the first client that echoes this
// server's own ETag header — which is unquoted, see the GET's ETag comment.
//
// THE QUOTES ARE STRIPPED AT BOTH ENDS OR NEITHER, and that is a measured fix
// rather than a tidiness pass. TrimPrefix on its own accepts `"4` and refuses
// `"4"`, because the trailing quote survives into ParseInt and the canonical
// spelling RFC 9110 writes is the one that fails. A half-quoted value is refused
// by the same arm as every other malformed one, which is the right answer for a
// value that is not a tag in either spelling.
//
// A WEAK TAG IS REFUSED, and the alternative is worth naming: RFC 9110 §12.3 gives
// a recipient of If-Match three ways to fail and one of them is to ignore the
// field. Ignoring it here would make this an unconditional write, which is the
// exact thing the required-validator rule exists to prevent — so a W/ prefix is a
// 400 and nothing more.
//
// THE W/ BRANCH IS AN EARLY, BETTER-WORDED REFUSAL, and not a distinct outcome.
// Read the code below and you will not find behaviour that DEPENDS on it:
// `W/"3"` never reaches ParseInt as a number either way, because the quote strip
// leaves `W/3`-ish text and ParseInt refuses it, so the branch is unreachable as a
// separate result. It is here because the message a weak tag earns is the one a
// reader of a log or a ticket needs — "this is a weak validator" beats "this is
// not an integer tag" for a client that echoed an ETag it was given — and because
// a future change to the quote strip or to ParseInt's tolerance would otherwise
// change the weak-tag answer silently. Do not go looking for a behaviour that
// depends on it.
//
// A LIST IS REFUSED TOO, for the same reason as a weak tag: "3, 4" would have to
// mean "either", which is not a compare-and-swap.
//
// ok is false for an empty value, and the caller tells that apart from a
// malformed one to answer 428 or 400 respectively — the empty case comes back
// wrapped in errIfMatchMissing so the caller branches with errors.Is rather than
// by re-reading the header. A negative version is refused by the same arm: version
// 0 means "never written" and no row is ever below 1.
func settingsIfMatch(header string) (version int64, err error) {
	value := strings.TrimSpace(header)
	if value == "" {
		return 0, errIfMatchMissing
	}
	if strings.HasPrefix(value, "W/") {
		return 0, fmt.Errorf("settings: If-Match is a weak validator: %w", errIfMatchMalformed)
	}
	// Both quotes come off together, or the value is left exactly as it arrived
	// and ParseInt refuses it. This is a hand-rolled both-or-neither strip rather
	// than strings.Cut, and the code is the better of the two: Cut splits at the
	// FIRST separator and returns (before, after, found), so a lone `"` comes back
	// as ("", "", true) — found is true with an empty pair — and a caller using
	// it would hand ParseInt the empty string, which is 0 and therefore "the
	// document has never been written". The HasPrefix-and-HasSuffix pair below
	// cannot do that: a one-character value fails the len >= 2 test and reaches
	// ParseInt whole.
	if len(value) >= 2 && strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`) {
		value = value[1 : len(value)-1]
	}
	parsed, parseErr := strconv.ParseInt(value, 10, 64)
	if parseErr != nil || parsed < 0 {
		return 0, fmt.Errorf("settings: If-Match is not an integer tag: %w", errIfMatchMalformed)
	}
	return parsed, nil
}

// ifNoneMatchIsCurrent reports whether the request's If-None-Match already
// carries the document's version.
//
// A deliberate non-implementation of RFC 9110 §13.2.2's full matcher, and the
// scope is stated here so it is a decision rather than a gap: only a strong tag
// equal to the current version counts, "*" does not, and a list does not. See the
// GET's conditional-arm comment for why a server that honoured those would answer
// a 304 for a document the caller never saw.
//
// THE QUOTES COME OFF AT BOTH ENDS OR NEITHER, and the reason it is written the
// way it is below rather than with strings.Trim is measured: Trim strips EVERY
// leading and trailing quote, so `""3""` trimmed to `3` and matched version 3 — a
// value that is not a tag in any spelling was treated as one. The one-pair strip
// CutPair would give is not in this toolchain's strings package (there is
// Cut, CutLast, CutPrefix and CutSuffix and no pair-aware form), so the rule is
// written out and it is the SAME both-or-neither rule settingsIfMatch applies to
// If-Match, which is the point: the two sides of the CAS now read the same way.
func ifNoneMatchIsCurrent(r *http.Request, version int64) bool {
	header := r.Header.Get("If-None-Match")
	if header == "" {
		return false
	}
	value := strings.TrimSpace(header)
	// One pair comes off, and only when both ends carry a quote — so a lone `"`
	// fails the length test and is compared whole rather than trimmed to nothing,
	// and `""3""` loses one pair and is left as `"3"`, which is not the version.
	if len(value) >= 2 && strings.HasPrefix(value, `"`) && strings.HasSuffix(value, `"`) {
		value = value[1 : len(value)-1]
	}
	return value == strconv.FormatInt(version, 10)
}
