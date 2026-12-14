// Error sentinels for the pairing store, and for settings sync.
//
// The four ErrCode* sentinels mirror auth.ErrCodeExpired / ErrCodeConsumed /
// ErrCodeUnknown, and they exist because internal/store must not import
// internal/auth: store's only non-stdlib import is pgx, and auth's only
// non-stdlib surface is net/http, crypto and encoding
// (ARCHITECTURE.md, "The dependency rule").
//
// The translation happens ONE LAYER UP, in internal/server, which is the one
// package that imports store and the only one the design assigns status mapping
// to. It is not a translation in auth, and it cannot be: auth imports nothing of
// ours, so auth cannot name these values, and errors.Is matches by IDENTITY, so
// an "auth mirror" sentinel with the same message would be a different value
// that never matches. What auth does is wrap with %w and add nothing:
//
//	errors.Is(err, store.ErrCodeExpired)  -> HTTP 410
//	errors.Is(err, store.ErrCodeConsumed) -> HTTP 409
//	errors.Is(err, store.ErrCodeUnknown)  \
//	store.ErrCodeNotFound                /-> pass through UNLABELLED -> HTTP 410, collapsed
//
// The last two share one line on purpose. auth cannot name store.ErrCodeNotFound
// (no import), so the service wraps whatever it gets with %w and adds no label;
// both states arrive at the HTTP layer unlabelled and the handler collapses them
// onto the same response as expired. Do not write a comment claiming auth
// "translates" one into the other — that translation is impossible in this
// dependency direction.
//
// Nothing above the HTTP layer may branch on these by string. Every error this
// package returns is wrapped with %w, never %v, so errors.Is stays transparent
// through every layer.
//
// ErrSettingsConflict is the fifth and the first whose subject is not a pairing
// code. It sits here for the same rule rather than a shared subject: it is a
// value a caller above the HTTP layer branches on, and this file is where those
// values are declared.

package store

import "errors"

// ErrCodeExpired means the pairing code exists but its expires_at has passed.
// The caller must tell the user to mint a new code, which is why it is
// distinguishable from the two below.
var ErrCodeExpired = errors.New("store: pairing code has expired")

// ErrCodeConsumed means the pairing code has already been claimed. A second
// claim of the same code is a replay, kept distinguishable for forensics —
// stamp-and-keep means the row survives.
var ErrCodeConsumed = errors.New("store: pairing code has already been claimed")

// ErrCodeUnknown means the claim's UPDATE matched no row and the classification
// read could not say which of the two above it was. It is the catch-all, and the
// handler collapses it onto the same response as ErrCodeExpired on purpose:
// "does this code exist" is the one answer worth hiding. It is also the label
// for a code whose owner was deleted — ON DELETE SET NULL leaves the row
// claimable but unowned, which is a real state and must not be mislabelled.
var ErrCodeUnknown = errors.New("store: pairing code is not claimable")

// ErrCodeNotFound means no pairing_codes row carries this hash at all — the hash
// was never inserted, or was inserted against a different code. The design's
// error table omits this case; without a label it would be indistinguishable
// from a row the classification read could not name, which is a lie about a
// state the store can actually see. Nothing above this package may name it
// either (no auth -> store import), so it passes through unlabelled and is
// collapsed by the handler exactly as ErrCodeUnknown is.
var ErrCodeNotFound = errors.New("store: pairing code not found")

// ErrSettingsConflict means the CAS lost: another device wrote a newer version
// between the reader's GET and this PUT. Zero rows affected is the signal, and
// it is the same mechanism claimSQL documents — PostgreSQL re-evaluates the
// WHERE clause against the newest committed tuple version (EvalPlanQual).
//
// It is the fifth sentinel in this file and the first whose subject is not a
// pairing code, and the reason it sits here beside the other four is the one rule
// this file exists to enforce: every value a caller above the HTTP layer may
// branch on is declared here, wrapped with %w and never with %v, so errors.Is
// stays transparent through every layer. Callers above it cannot tell "stale"
// from "created" by message — they tell by identity — and nothing above the HTTP
// layer may branch on these by string.
//
// IT IS NOT THE LABEL FOR EVERY FAILED WRITE. A first push that loses a
// primary-key conflict and a first push whose owner does not exist both arrive as
// SQLSTATE 23503; neither is returned wrapped in this sentinel, and
// WriteUserSettings' doc comment is where that decision is recorded, because
// telling a client its version is stale when no tenant exists is a lie about a
// state the store can see.
var ErrSettingsConflict = errors.New("store: settings version conflict")
