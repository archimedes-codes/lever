// SessionService tests: the mint, the lookup, the regeneration at sign-in, the
// revocation at sign-out, the expiry rule, and the no-credential-in-logs
// property.
//
// The HTTP half lives in middleware_test.go; the fake lives in
// session_fake_store_test.go.
package web

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"testing"
	"time"
)

// TestNewSessionServiceIsNilSafe picks the second of the two allowed answers
// for a nil store: NewSessionService accepts nil and the nil becomes a typed
// ErrStoreUnavailable at the call. It does NOT panic, because a nil store is a
// legitimate deployment (no database configured) and a panic in a request
// goroutine is the one way to make that deployment fail badly.
func TestNewSessionServiceIsNilSafe(t *testing.T) {
	// The TTL is positive here on purpose: the nil store and the nil TTL are two
	// different decisions, and mixing them would let one mask the other.
	svc := NewSessionService(nil, SessionConfig{TTL: time.Hour})
	if svc == nil {
		t.Fatal("NewSessionService(nil, SessionConfig{TTL: time.Hour}) returned a nil *SessionService")
	}

	_, err := svc.SignIn(t.Context(), "user-1")
	if !errors.Is(err, ErrStoreUnavailable) {
		t.Errorf("SignIn with a nil store returned %v, want ErrStoreUnavailable", err)
	}
	_, err = svc.Authenticate(t.Context(), "whatever")
	if !errors.Is(err, ErrStoreUnavailable) {
		t.Errorf("Authenticate with a nil store returned %v, want ErrStoreUnavailable", err)
	}
	if err := svc.SignOut(t.Context(), "whatever"); !errors.Is(err, ErrStoreUnavailable) {
		t.Errorf("SignOut with a nil store returned %v, want ErrStoreUnavailable", err)
	}
	if _, err := svc.SweepExpired(t.Context(), time.Now()); !errors.Is(err, ErrStoreUnavailable) {
		t.Errorf("SweepExpired with a nil store returned %v, want ErrStoreUnavailable", err)
	}
}

// TestNewSessionServiceRejectsANonPositiveTTL is the other half of the
// nil-safety decision: a nil STORE is a deployment, a nil TTL is a bug.
// config.Load already rejects a zero LEVER_SESSION_TTL, and this is the second
// gate that keeps a mis-wired composition root from minting sessions that are
// born expired.
func TestNewSessionServiceRejectsANonPositiveTTL(t *testing.T) {
	for _, ttl := range []time.Duration{0, -time.Second} {
		svc := NewSessionService(newFakeSessionStore(), SessionConfig{TTL: ttl})
		if svc != nil {
			t.Errorf("NewSessionService(store, %v) returned a service, want nil", ttl)
			continue
		}
	}
}

// TestSignInMintsDistinctIDs is the "two calls do not collide" half of the
// entropy claim: 256 bits of crypto/rand, so two mints are different values.
func TestSignInMintsDistinctIDs(t *testing.T) {
	fake := newFakeSessionStore()
	svc := NewSessionService(fake, SessionConfig{TTL: time.Hour})

	first, err := svc.SignIn(t.Context(), "user-1")
	if err != nil {
		t.Fatalf("SignIn() returned an unexpected error: %v", err)
	}
	second, err := svc.SignIn(t.Context(), "user-2")
	if err != nil {
		t.Fatalf("SignIn() returned an unexpected error: %v", err)
	}

	if first == second {
		t.Fatal("two SignIn calls minted the same session id")
	}
	if len(fake.liveSessionIDs()) != 2 {
		t.Errorf("fake holds %d rows, want 2", len(fake.liveSessionIDs()))
	}
}

// TestSignInMintsAHexEncodedSessionID pins the shape ADR 0003 decided: 32
// random bytes hex-encoded, so 64 lowercase hex characters and nothing else.
// It is deliberately NOT internal/auth's base64url mint().
func TestSignInMintsAHexEncodedSessionID(t *testing.T) {
	svc := NewSessionService(newFakeSessionStore(), SessionConfig{TTL: time.Hour})

	id, err := svc.SignIn(t.Context(), "user-1")
	if err != nil {
		t.Fatalf("SignIn() returned an unexpected error: %v", err)
	}
	if len(id) != sessionIDHexChars {
		t.Errorf("len(session id) = %d, want %d", len(id), sessionIDHexChars)
	}
	raw, err := hex.DecodeString(id)
	if err != nil {
		t.Fatalf("session id %q is not lowercase hex: %v", id, err)
	}
	if len(raw) != sessionIDBytes {
		t.Errorf("session id decoded to %d bytes, want %d", len(raw), sessionIDBytes)
	}
}

// TestAuthenticateResolvesAJustMintedID is the happy path the other tests
// depend on: an id SignIn minted is an id Authenticate accepts, carrying the
// same user id.
func TestAuthenticateResolvesAJustMintedID(t *testing.T) {
	svc := NewSessionService(newFakeSessionStore(), SessionConfig{TTL: time.Hour})

	id, err := svc.SignIn(t.Context(), "user-1")
	if err != nil {
		t.Fatalf("SignIn() returned an unexpected error: %v", err)
	}

	got, err := svc.Authenticate(t.Context(), id)
	if err != nil {
		t.Fatalf("Authenticate() returned an unexpected error: %v", err)
	}
	if got.ID != "user-1" {
		t.Errorf("Authenticate().ID = %q, want user-1", got.ID)
	}
	// The Human carries IDENTITY ONLY. The session id it authenticated with is
	// not on it, because slog renders a struct by its fields and a credential on
	// a loggable type is a credential in the log — see Human's doc and
	// TestHumanNeverLeaksTheSessionID.
	if got != (Human{ID: "user-1"}) {
		t.Errorf("Authenticate() = %+v, want Human{ID: user-1} and nothing else", got)
	}
	if strings.Contains(fmt.Sprint(got), id) {
		t.Error("the Human returned by Authenticate carries the session id")
	}
}

// TestAuthenticateAnUnknownIDIsNotFound is the state a browser with a stale or
// forged cookie lands in.
func TestAuthenticateAnUnknownIDIsNotFound(t *testing.T) {
	svc := NewSessionService(newFakeSessionStore(), SessionConfig{TTL: time.Hour})

	_, err := svc.Authenticate(t.Context(), strings.Repeat("ab", sessionIDBytes))
	if !errors.Is(err, ErrNoSession) {
		t.Errorf("Authenticate with an unknown id returned %v, want ErrNoSession", err)
	}
}

// TestAuthenticateAnExpiredIDIsTheSameNotFound is the indistinguishability
// requirement: an expired row and a row that never existed must answer the same
// sentinel, so a caller cannot probe which session ids are real.
func TestAuthenticateAnExpiredIDIsTheSameNotFound(t *testing.T) {
	fake := newFakeSessionStore()
	svc := NewSessionService(fake, SessionConfig{TTL: time.Hour})

	// Minted live, then aged past its expiry through the store directly: the
	// service's own TTL is what SignIn stamps, and this test is about the row,
	// not about the stamping.
	id, err := svc.SignIn(t.Context(), "user-1")
	if err != nil {
		t.Fatalf("SignIn() returned an unexpected error: %v", err)
	}
	if err := fake.InsertSession(t.Context(), id, "user-1", time.Now().Add(-time.Nanosecond)); err != nil {
		t.Fatalf("InsertSession() returned an unexpected error: %v", err)
	}

	expired, expiredErr := svc.Authenticate(t.Context(), id)
	unknown, unknownErr := svc.Authenticate(t.Context(), strings.Repeat("cd", sessionIDBytes))

	if !errors.Is(expiredErr, ErrNoSession) {
		t.Errorf("Authenticate with an expired id returned %v, want ErrNoSession", expiredErr)
	}
	if !errors.Is(unknownErr, ErrNoSession) {
		t.Errorf("Authenticate with an unknown id returned %v, want ErrNoSession", unknownErr)
	}
	if expired != (Human{}) || unknown != (Human{}) {
		t.Errorf("an expired or unknown session must answer the zero Human, got %v and %v", expired, unknown)
	}
	// The two answers are the same in every way a caller can observe, which is
	// the whole point: same sentinel, same value, same error string.
	if expiredErr.Error() != unknownErr.Error() {
		t.Errorf("expired and unknown answered differently: %q vs %q", expiredErr, unknownErr)
	}
}

// TestSignInRegeneratesTheSessionID is the load-bearing test of the three
// constraints. A pre-sign-in id — the one an anonymous browser holds, the one a
// session-fixation attacker could plant — must not authenticate after sign-in.
//
// HONEST RECORDING, because the task asks for it: NO normative source names the
// anonymous-browser-to-session transition as a privilege change. ASVS V7.2.4
// and V3.2.1 are about authenticating a user, not about transferring ownership
// of a session; OWASP's "the session ID must be renewed or regenerated after
// any privilege level change" is a rule about privilege changes, and treating
// "anonymous browser that can mint pairing codes" as one is a REASONABLE
// INFERENCE, not a citation. gitea's behaviour is the working precedent
// (it moves session data to a new id so an id known before sign-in is never
// authenticated), and the fix is cheap enough that the inference is the right
// call — but it is an inference and is labelled as one.
func TestSignInRegeneratesTheSessionID(t *testing.T) {
	fake := newFakeSessionStore()
	svc := NewSessionService(fake, SessionConfig{TTL: time.Hour})

	// The anonymous browser holds a MINTED id from before sign-in — the shape a
	// real pre-sign-in id has, and the shape SignIn is able to look up. A
	// hand-made string would not do: Authenticate refuses a malformed id without
	// touching the store, so the test would pass for the wrong reason.
	preSignIn, err := svc.SignIn(t.Context(), "user-1")
	if err != nil {
		t.Fatalf("SignIn() returned an unexpected error: %v", err)
	}
	// The id is live before sign-in, so the assertion below is about what
	// sign-in does to it rather than about it never having existed.
	if _, err := svc.Authenticate(t.Context(), preSignIn); err != nil {
		t.Fatalf("the pre-sign-in session does not authenticate before sign-in: %v", err)
	}

	// AND the id presented to the sign-in itself is not adopted even when the
	// caller hands it over: SignIn takes no session id at all, which is the
	// structural half of the guarantee. The half that can be tested through the
	// public surface is that the row a pre-sign-in id held is gone afterwards.

	after, err := svc.SignIn(t.Context(), "user-1")
	if err != nil {
		t.Fatalf("SignIn() returned an unexpected error: %v", err)
	}
	if after == preSignIn {
		t.Fatal("SignIn adopted the id presented before sign-in instead of regenerating it")
	}

	if _, err := svc.Authenticate(t.Context(), preSignIn); !errors.Is(err, ErrNoSession) {
		t.Errorf("the pre-sign-in id still authenticates after sign-in: %v", err)
	}
	if _, err := svc.Authenticate(t.Context(), after); err != nil {
		t.Errorf("the regenerated id does not authenticate: %v", err)
	}
}

// TestSignOutDeletesTheRow is the revocation story CONTEXT.md describes:
// revocation is deleting a row, so a signed-out id stops working at once.
func TestSignOutDeletesTheRow(t *testing.T) {
	fake := newFakeSessionStore()
	svc := NewSessionService(fake, SessionConfig{TTL: time.Hour})

	id, err := svc.SignIn(t.Context(), "user-1")
	if err != nil {
		t.Fatalf("SignIn() returned an unexpected error: %v", err)
	}
	if err := svc.SignOut(t.Context(), id); err != nil {
		t.Fatalf("SignOut() returned an unexpected error: %v", err)
	}

	if _, err := svc.Authenticate(t.Context(), id); !errors.Is(err, ErrNoSession) {
		t.Errorf("a signed-out id still authenticates: %v", err)
	}
	if len(fake.liveSessionIDs()) != 0 {
		t.Errorf("fake still holds %d rows, want 0", len(fake.liveSessionIDs()))
	}

	// Signing out an id that is already gone is not an error: the caller asked
	// for a state, and the state holds.
	if err := svc.SignOut(t.Context(), strings.Repeat("01", sessionIDBytes)); err != nil {
		t.Errorf("SignOut on an unknown id returned %v, want nil", err)
	}
}

// TestSweepExpiredDeletesLapsedRowsOnly pins the sweep that keeps the sessions
// table from growing forever.
func TestSweepExpiredDeletesLapsedRowsOnly(t *testing.T) {
	fake := newFakeSessionStore()
	svc := NewSessionService(fake, SessionConfig{TTL: time.Hour})

	live, err := svc.SignIn(t.Context(), "user-1")
	if err != nil {
		t.Fatalf("SignIn() returned an unexpected error: %v", err)
	}
	_ = live
	if err := fake.InsertSession(t.Context(), strings.Repeat("23", sessionIDBytes), "user-2", time.Now().Add(-time.Minute)); err != nil {
		t.Fatalf("InsertSession() returned an unexpected error: %v", err)
	}
	if err := fake.InsertSession(t.Context(), strings.Repeat("45", sessionIDBytes), "user-3", time.Now().Add(time.Hour)); err != nil {
		t.Fatalf("InsertSession() returned an unexpected error: %v", err)
	}

	deleted, err := svc.SweepExpired(t.Context(), time.Now())
	if err != nil {
		t.Fatalf("SweepExpired() returned an unexpected error: %v", err)
	}
	if deleted != 1 {
		t.Errorf("SweepExpired deleted %d rows, want 1", deleted)
	}
	if _, err := svc.Authenticate(t.Context(), live); err != nil {
		t.Errorf("the live session was swept: %v", err)
	}
}

// TestSignInRejectsAnEmptyUserID is a guard rather than a feature: a session row
// with no owner authenticates a browser as nobody.
func TestSignInRejectsAnEmptyUserID(t *testing.T) {
	svc := NewSessionService(newFakeSessionStore(), SessionConfig{TTL: time.Hour})

	if _, err := svc.SignIn(t.Context(), ""); !errors.Is(err, ErrEmptyUserID) {
		t.Errorf("SignIn(\"\") returned %v, want ErrEmptyUserID", err)
	}
}

// TestSessionServiceNeverLogsACredential is the opposite of a leak test: the
// session id is a live credential until it expires, so it must not appear in a
// single log record this package writes. Every path that touches an id runs
// here — mint, authenticate, sign out, sweep, and a rejected empty user id —
// with the logger at Debug so nothing is filtered out by level.
func TestSessionServiceNeverLogsACredential(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	fake := newFakeSessionStore()
	svc := NewSessionService(fake, SessionConfig{TTL: time.Hour}, WithLogger(logger))

	ctx := context.Background()
	id, err := svc.SignIn(ctx, "user-1")
	if err != nil {
		t.Fatalf("SignIn() returned an unexpected error: %v", err)
	}
	if _, err := svc.Authenticate(ctx, id); err != nil {
		t.Fatalf("Authenticate() returned an unexpected error: %v", err)
	}
	if _, err := svc.Authenticate(ctx, strings.Repeat("67", sessionIDBytes)); err == nil {
		t.Fatal("Authenticate with an unknown id returned no error")
	}
	if err := svc.SignOut(ctx, id); err != nil {
		t.Fatalf("SignOut() returned an unexpected error: %v", err)
	}
	if _, err := svc.SweepExpired(ctx, time.Now()); err != nil {
		t.Fatalf("SweepExpired() returned an unexpected error: %v", err)
	}
	if _, err := svc.SignIn(ctx, ""); err == nil {
		t.Fatal("SignIn with an empty user id returned no error")
	}

	recorded := logs.String()
	if recorded == "" {
		t.Fatal("the service wrote no log records at all; this test would pass vacuously")
	}
	if strings.Contains(recorded, id) {
		t.Error("a log record contains the session id; a session id is a live credential until it expires")
	}
	if strings.Contains(recorded, sessionKey(id)) {
		t.Error("a log record contains the hash of the session id; the hash is the column's business, not the log's")
	}
	// The id must be absent from the error text too, because an error can be
	// logged or rendered by a handler that never reaches a log call.
	if _, err := svc.Authenticate(ctx, id); err != nil {
		if strings.Contains(err.Error(), id) {
			t.Errorf("the error text contains the session id: %v", err)
		}
	}
}

// TestHumanStringNeverLeaksTheSessionID is the same property one level down:
// Human.String exists so a struct can never be logged as a raw value that a
// future field would turn into a leak.
func TestHumanNeverLeaksTheSessionID(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	svc := NewSessionService(newFakeSessionStore(), SessionConfig{TTL: time.Hour}, WithLogger(logger))

	id, err := svc.SignIn(t.Context(), "user-1")
	if err != nil {
		t.Fatalf("SignIn() returned an unexpected error: %v", err)
	}
	human, err := svc.Authenticate(t.Context(), id)
	if err != nil {
		t.Fatalf("Authenticate() returned an unexpected error: %v", err)
	}

	rendered := human.String()
	if strings.Contains(rendered, id) {
		t.Errorf("Human.String() = %q, which contains the session id", rendered)
	}
	if !strings.Contains(rendered, "user-1") {
		t.Errorf("Human.String() = %q, want it to name the user", rendered)
	}

	logs.Reset()
	// THE REALISTIC MISTAKE, AND IT IS A REAL ONE: slog's JSON handler renders a
	// struct attribute by its FIELDS, not through its String method — the text
	// handler calls String, the JSON handler does not. So `logger.Info("signed
	// in", "human", human)` on a Human that carries a SessionID field prints the
	// session id in plaintext, whatever String says.
	//
	// This test asserts the opposite of a leak, so it fails today, and the fix is
	// not to weaken the assertion: it is to stop putting the credential on a type
	// a handler might log. The session id a handler needs lives on the SERVICE,
	// which reads it from the request itself, so nothing has to carry it.
	logger.Info("signed in", "human", human)
	if strings.Contains(logs.String(), id) {
		t.Error("logging a Human leaked the session id: slog renders a struct by its fields, so a credential on the struct is a credential in the log")
	}
	if !strings.Contains(logs.String(), "user-1") {
		t.Errorf("logging a Human did not name the user either:\n%s", logs.String())
	}
}
