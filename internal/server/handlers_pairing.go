package server

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/archimedes-codes/lever/internal/store"
)

// The claim route's error status taxonomy. It is the design's table, and the
// reason it is expressed here rather than in internal/auth is error identity:
//
//	ErrCodeConsumed       -> 409 Conflict   (a replay; checked FIRST)
//	ErrCodeExpired        -+
//	ErrCodeUnknown        |- 410 Gone, ONE message (expired is
//	ErrCodeNotFound       -+   indistinguishable from unknown, on purpose)
//	anything else         -> 500 (never 401: a database failure is not a
//	                                  credential failure)
//
// All four names above are internal/store's, which is why this file imports it
// and deliberately does NOT import internal/auth: a method call on
// s.deps.Pairing does not require importing the package that declares the type,
// and server.go already imports auth for Deps. An unused import here would be a
// build error.
//
// auth declares ErrCodeExpired, ErrCodeConsumed and ErrCodeUnknown of its own,
// naming the same three outcomes in prose. They are NOT dead concepts: they are
// what auth's own tests produce, and what a fake store driving the pairing
// service directly produces. They are simply not the values the real
// store puts on the wire, because internal/store cannot import internal/auth,
// and errors.Is matches by IDENTITY, not by message — two errors.New calls with
// byte-identical text are different values. So no auth-side predicate could ever
// classify a real claim failure, and the translation is made here, in the layer
// the design assigns status mapping to.

// maxClaimBodyBytes is the largest request body the claim route will read. It
// bounds the first request-body read in lever: nothing in this package (or the
// whole module) reads r.Body today, and the transport timeouts in
// newHTTPServer bound time, not bytes, so a client can otherwise drip an
// arbitrarily large body for the whole ReadTimeout window.
//
// The real body is far smaller: {"code":"lever_pair_" + 44 base64url characters}
// is 66 bytes, and 512 leaves room for indentation and a few extra keys while
// still refusing the flood. The shape follows maxRequestIDLen
// (middleware.go), which is this repo's only in-tree precedent for bounding
// untrusted input: a named constant with a doc comment saying what it bounds.
const maxClaimBodyBytes = 512

// The claim route's error messages. They are fixed string literals on purpose,
// per respond.go's contract: a wrapped error can carry SQL, a file path or a
// connection string to an unauthenticated client. Never pass a wrapped error's
// text to respondError.
//
// FIVE constants and no sixth: there is deliberately NO expiry-flavoured
// message. The expired, unknown and never-inserted states collapse into ONE
// arm, so there is no separate expiry answer left to name — and the collapse
// being one arm is what makes "the same response as expired" structurally true
// rather than a convention two arms happen to agree on.
const (
	// claimCodeRequiredMessage answers a body that is absent, unparseable, or
	// carries no code. It deliberately does not say "the code is wrong" — an
	// unparseable body leaks nothing about whether a code exists, and reusing
	// the unusable message here would hand an attacker a free oracle on
	// formatting ("your syntax was right, the code was dead").
	claimCodeRequiredMessage = "a pairing code is required"
	// claimCodeUnusableMessage answers the whole StatusGone arm: the code has
	// expired, or its row matched and nothing could label which of the two
	// claimable states it was, or its hash was never inserted at all.
	//
	// ONE constant for all three is the point, not a tidiness: "does this code
	// exist" is the one answer worth hiding, so the three states must be
	// byte-identical on the wire and not merely equal in status. A test asserts
	// the bodies are ==-equal rather than comparing two near-identical strings.
	claimCodeUnusableMessage = "the pairing code is not valid"
	// claimCodeConsumedMessage answers a claim of an already-claimed code.
	// Distinguishable for forensics — stamp-and-keep preserves the evidence —
	// and reveals only that this code was already used, which the client already
	// knows once it has tried twice.
	claimCodeConsumedMessage = "the pairing code has already been claimed"
	// claimUnavailableMessage answers a nil Deps.Pairing: the deployment has
	// no database, so no code can be stored or consumed.
	claimUnavailableMessage = "pairing is unavailable: no database is configured"
	// claimInternalMessage is the catch-all. The underlying error is logged,
	// never sent: a driver error can name a host, a constraint or a statement.
	claimInternalMessage = "the claim could not be completed"
)

// claimRequest is the body of POST /v1/pairing/claim.
//
// It carries exactly one field on purpose. The device name is supplied at mint
// time by the trusted caller and a claim cannot override it — the claim
// transaction reads device_name out of the pairing_codes row, not out of this
// body — so accepting a name here would create a second source of truth for a
// field the client cannot influence.
type claimRequest struct {
	// Code is the one-time pairing code to claim.
	Code string `json:"code"`
}

// claimResponse is the body of a successful claim, and the only place a device
// token is ever rendered.
//
// It carries ONE field on purpose. The store's claim returns
// (deviceID, token, error), but the pairing service forwards only the token,
// and the design's error table says "Claim succeeded | 201 +
// token" — no device identifier. RFC 8628 §3.3's token response is the same
// shape (access_token / token_type / expires_in, no device id). Adding one back
// is an additive change to the service's signature plus this struct; nothing
// external consumes the claim response yet, so the cheaper direction is to add
// it when a client asks rather than to ship a field nobody reads.
type claimResponse struct {
	// Token is the long-lived device token. It is shown exactly once: only
	// its SHA-256 hash is stored, so a client that loses it must pair again.
	Token string `json:"token"`
}

// handlePairingClaim claims a pairing code and answers 201 with the token it
// may now use.
//
// This is lever's first handler to read a request body, so it also sets the
// precedent for every later POST route: bound the body (maxClaimBodyBytes),
// reject a shape error with 400 rather than 500, and map service sentinels to
// statuses here — the design's boundary table gives server handlers "request
// parsing, status mapping, response JSON" and nothing else.
//
// The claim route is unauthenticated by design (the code is the credential) and
// is protected only by chimw.ThrottleBacklog, which is a concurrency limiter and
// NOT a rate limiter; rate limiting is card tsk_00a2c535.
//
// Nothing here logs a code or a token. They are secrets, and the request logger
// (middleware.go requestLogger) writes exactly nine fields — method, path,
// status, duration, duration_ms, request_id, bytes, remote, route — none of
// which can carry a body. The one log line this handler adds carries an error
// that never has a code in it: the pairing service deliberately keeps the
// presented code out of every message it builds.
func (s *Server) handlePairingClaim(w http.ResponseWriter, r *http.Request) {
	// First statement, before any body is read: a deployment with no
	// database must not spend a request's worth of parsing to answer 503.
	if s.deps.Pairing == nil {
		respondError(w, http.StatusServiceUnavailable, claimUnavailableMessage)
		return
	}

	var req claimRequest
	// http.MaxBytesReader makes the transport fail a body over the ceiling
	// instead of buffering it. net/http owns r.Body, so it is never closed
	// here; reading it returns EOF, not an error.
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxClaimBodyBytes))
	// Unknown keys are refused rather than ignored. The body carries one field,
	// and a client sending anything else is either a version skew or is
	// probing for a field this handler never reads; a 400 says so once,
	// loudly, instead of quietly pairing while ignoring half the request.
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		s.logger.Error("claim: unreadable request body", "error", err)
		respondError(w, http.StatusBadRequest, claimCodeRequiredMessage)
		return
	}
	if req.Code == "" {
		respondError(w, http.StatusBadRequest, claimCodeRequiredMessage)
		return
	}

	token, err := s.deps.Pairing.ClaimPairingCode(r.Context(), req.Code)
	// Two return values, NOT three: the service withholds the device id, and
	// the store's (deviceID, token, error) is a different signature.
	//
	// The arm ORDER below is load-bearing:
	//
	//   1. err == nil                     -> 201 + token
	//   2. ErrCodeConsumed                -> 409
	//   3. ErrCodeExpired|Unknown|NotFound -> 410, ONE message
	//   4. default                        -> 500, never 401
	//
	// Consumed is checked BEFORE expired on purpose. A row can be both consumed
	// and expired — a code claimed a second time after its TTL lapsed — and
	// that is a REPLAY, not a dead code. The design keeps it distinguishable
	// (stamp-and-keep preserves the evidence), so the replay answer must win
	// the race.
	//
	// The two arms that DO collapse share one message constant, so the collapse
	// is structural rather than a convention. And no arm here can swallow a
	// plain database error into a 410: arm 3 names three specific store
	// sentinels, so anything else falls to default and answers 500 — turning an
	// outage into a "go mint a new code" would be the worst available lie.
	switch {
	case err == nil:
		respondJSON(w, http.StatusCreated, claimResponse{Token: token})
	case errors.Is(err, store.ErrCodeConsumed):
		// FIRST, ahead of expiry: consumed-and-expired is a replay and the
		// design wants it distinguishable for forensics.
		respondError(w, http.StatusConflict, claimCodeConsumedMessage)
	case errors.Is(err, store.ErrCodeExpired),
		errors.Is(err, store.ErrCodeUnknown),
		errors.Is(err, store.ErrCodeNotFound):
		// ONE arm, ONE shared message, three states. An expired code; a code
		// whose row matched but nothing could label it; and a hash that was
		// never inserted at all. The last two are deliberately
		// indistinguishable from the first: "does this code exist" is the one
		// answer worth hiding, so they are byte-identical, not merely equal in
		// status.
		respondError(w, http.StatusGone, claimCodeUnusableMessage)
	default:
		// Every error that is not one of the four store sentinels: driver
		// failures, context cancellation, and the 23505-on-devices.token_hash
		// case the design calls impossible at 256 bits. A DB failure is a
		// server failure: it is NEVER a 401, which would blame the client for
		// our outage, and it is never a 410, which would tell a client to go
		// mint a new code while the database is down. The error itself is
		// logged, and the client gets a fixed string.
		//
		// If a wrapped store sentinel arrives here, this handler is answering
		// 500 for a state the design never reserved 500 for — a sentinel is
		// missing from arm 3 or the arms are out of order.
		s.logger.Error("claim: pairing service failed", "error", err)
		respondError(w, http.StatusInternalServerError, claimInternalMessage)
	}
}
