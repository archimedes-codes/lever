package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"time"
)

// jsonContentType is the single Content-Type every response that carries a
// representation carries. The charset is explicit so clients do not have to
// guess, and every route that answers with a body — the 404 and the 405
// included — answers in JSON, so a client can parse any response without
// sniffing.
//
// THE QUALIFIER IS LOAD-BEARING AND NOT A HEDGE. "Every response" was true
// until the 304 arm was split out of respondJSON, and is not what this package
// promises now: RFC 9110 §8.6 says a 304's header block MUST NOT include
// Content-Type or any other field describing the representation, so respondJSON
// deliberately answers a 304 with none — see its doc comment for the asymmetry
// and TestRespondJSONKeepsNoContentTypeOnANotModified for the pin. A 204 is the
// other bodyless status and it DOES carry this, because suppressing a 204's body
// says nothing about its header.
//
// So the rule is stated over responses with a representation rather than over
// responses, and the two bodyless statuses are the exception that proves it: the
// 204 keeps the header, the 304 may not have one.
const jsonContentType = "application/json; charset=utf-8"

// respondJSON writes payload as a JSON body with the given status.
//
// The payload is marshalled before any header is written, so a payload that
// cannot be encoded produces a plain 500 rather than a half-written response
// with a JSON Content-Type and a truncated body.
//
// A 204 and a 304 carry no body by RFC 9110, and net/http suppresses whatever
// is written to them at the transport — so a client sees an empty body while
// httptest.Recorder sees the bytes. Writing them here rather than leaving the
// handler to remember is the point: the trap is the next route that answers
// 204 and reaches for respondJSON out of habit.
//
// The two are NOT handled alike beyond that, and the asymmetry is RFC 9110
// §8.6 rather than a preference:
//
//   - A 204 DOES carry this package's Content-Type, and that is pinned from both
//     sides — TestRespondJSONKeepsTheContentTypeOnANoContent here and
//     handlers_devices_test.go's 204 case at the route. Every response that
//     carries a representation has one Content-Type — the 404 and the 405
//     included — and suppressing a 204's body does not mean suppressing its
//     header.
//   - A 304 carries NO Content-Type, because RFC 9110 §8.6 says the 304 header
//     block MUST NOT include Content-Type or any other field that describes the
//     representation: a 304 stands in for a 200 whose representation was already
//     fresh, so it re-sends that 200's field set, and a Content-Type describing a
//     body that by definition is not there describes nothing.
//
// The 304 arm stays in the function even though no route in the tree answers 304
// (grep StatusNotModified outside this file and its test finds nothing) because
// the trap being fenced is about the FUTURE route, not the present one: a
// conditional-GET handler added later must not be able to inherit a half-fixed
// version of this function, and it must not inherit the Content-Type either.
//
// The payload is NOT marshalled at all on either of those two statuses. That is
// deliberate rather than tidy: on a status whose body is discarded, a payload that
// cannot be marshalled must not turn a 204 into a 500, and skipping the marshal
// makes that fall out for free — there is no error to handle. The marshal-first
// rule above still governs every status that DOES carry a body.
func respondJSON(w http.ResponseWriter, status int, payload any) {
	// The 204: header, status, return — nothing marshalled and nothing written.
	if status == http.StatusNoContent {
		w.Header().Set("Content-Type", jsonContentType)
		w.WriteHeader(status)
		return
	}
	// The 304: status, return, and NO Content-Type. RFC 9110 §8.6 forbids a
	// payload on a 304 and the header set that goes with it, so setting this
	// package's one Content-Type here would ship a header the response is not
	// allowed to carry. Splitting the two arms is what makes that visible; one
	// shared arm was the bug.
	if status == http.StatusNotModified {
		w.WriteHeader(status)
		return
	}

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
// third body shape is added to a package where every response that carries a
// representation carries one Content-Type, the 404 and the 405 included.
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
