package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"
)

// jsonContentType is the single Content-Type every response carries. The
// charset is explicit so clients do not have to guess, and every route — the
// 404 and the 405 included — answers in JSON so a client can parse any
// response without sniffing.
const jsonContentType = "application/json; charset=utf-8"

// respondJSON writes payload as a JSON body with the given status.
//
// The payload is marshalled before any header is written, so a payload that
// cannot be encoded produces a plain 500 rather than a half-written response
// with a JSON Content-Type and a truncated body.
func respondJSON(w http.ResponseWriter, status int, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		respondError(w, http.StatusInternalServerError, "internal error")
		return
	}

	w.Header().Set("Content-Type", jsonContentType)
	w.WriteHeader(status)
	// The status line is already sent, so a failed write has no useful
	// response left to make; the client sees a short body and retries.
	_, _ = w.Write(body)
}

// errorBody is the shape of every error response: one "error" field holding a
// message safe to show a client.
type errorBody struct {
	// Error is a human-readable explanation of the failure.
	Error string `json:"error"`
}

// respondError answers a failure. The message must be a fixed string from this
// package or a deliberately client-safe error text — never a wrapped internal
// error, which can carry SQL, file paths or credentials.
func respondError(w http.ResponseWriter, status int, message string) {
	respondJSON(w, status, errorBody{Error: message})
}

// respondRetryAfter sets Retry-After, and sets nothing else. It is deliberately
// NOT a complete response: the caller answers the status and the message with
// respondError, so the one JSON error-body shape stays the only shape and no
// third body shape is added to a package whose contract is one Content-Type for
// every route, the 404 and the 405 included.
//
// It MUST be called BEFORE respondError. respondJSON writes Content-Type and
// then calls WriteHeader, so a header set after that is dropped and Go logs
// "superfluous WriteHeader call". A 429 with no Retry-After is the easy mistake
// to ship, and a test that checks only the status does not notice — which is why
// the test reads rec.Result().Header, not rec.Code.
//
// A delay over maxRetryAfter is OMITTED, not clamped to it, and the same goes
// for a delay that is zero or negative. A zero is omitted because a refused
// claim must not tell its client to retry immediately. The over-cap case is a
// DEFENSIVE guard, not a reachable path: rate.InfDuration
// (time.Duration(math.MaxInt64), 9223372036 seconds) is only returned by
// rate.Reservation.DelayFrom when the reservation is not ok, and ok is
// unconditionally true for n = 1. A header promising that is not a number any
// client can honour, and clamping it to maxRetryAfter would promise a retry the
// budget has not allowed yet.
//
// THAT BRANCH IS DEFENSIVE, NOT REACHABLE. Under ratelimit.Limiter's fixed
// mapping (Decision.RetryAfter = Reservation.DelayFrom(now)) a value of
// InfDuration cannot arrive: DelayFrom returns it only when !Reservation.OK(),
// and OK() is unconditionally true for n = 1 with burst >= 1. The guard stays
// because it is three characters wide and protects against a future caller, a
// different Reservation size, or a hand-built Decision — but do NOT describe
// InfDuration as something the limiter produces.
//
// The seconds arithmetic DIVIDES rather than converting through d.Seconds(),
// which overflows for InfDuration, and rounds UP, so a client that honours the
// header never retries before the budget allows it.
func respondRetryAfter(w http.ResponseWriter, retryAfter time.Duration) {
	if retryAfter <= 0 || retryAfter > maxRetryAfter {
		return
	}
	secs := int64(retryAfter / time.Second)
	if retryAfter%time.Second != 0 {
		secs++
	}
	w.Header().Set("Retry-After", strconv.FormatInt(secs, 10))
}
