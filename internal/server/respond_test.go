// Unit tests for respond.go: the one place every response in this package is
// written.
//
// This file is NEW, and its existence is the finding. respond.go had no test of
// its own — every respondJSON case in the tree was indirect, reached through a
// handler that happened to call it — which is how a 204 answering with a
// four-byte "null" body survived to be found by measurement rather than by a
// test. The cases here pin the contract at the function: what a body looks like,
// which statuses carry none, that the Content-Type survives a status that
// carries no body, and — the control — that a status which DOES carry a body
// still marshals and still writes.
//
// The handler-level pins stay where they are. This file is about respondJSON's
// own shape, not about any route: a route test that reaches here by accident
// still proves nothing about the 304 arm, and there is no 304 route in lever —
// which is exactly why the 304's Content-Type is pinned HERE, at the function
// that would hand it to that future route.
package server

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

// unmarshalablePayload fails json.Marshal at its first step. A channel cannot be
// marshalled — "json: unsupported type: chan int" — and it cannot be recovered
// from by a caller, which is the property the test needs: the failure is
// deterministic and needs no injected error.
type unmarshalablePayload chan int

// TestRespondJSONWritesThePayload pins the ordinary case: a 200 carries the
// marshalled payload and this package's single Content-Type.
//
// It is here because the cases below assert about ABSENCE, and an absence
// assertion passes vacuously against a function that writes nothing at all. This
// is the case that says the function still writes.
func TestRespondJSONWritesThePayload(t *testing.T) {
	rec := httptest.NewRecorder()

	respondJSON(rec, http.StatusOK, errorBody{Error: "a fixed message"})

	if rec.Code != http.StatusOK {
		t.Fatalf("respondJSON(200) = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	if want := `{"error":"a fixed message"}`; rec.Body.String() != want {
		t.Errorf("body = %q, want %q", rec.Body.String(), want)
	}
	if got := rec.Header().Get("Content-Type"); got != jsonContentType {
		t.Errorf("Content-Type = %q, want %q", got, jsonContentType)
	}
}

// TestRespondJSONWritesNoBodyOnNoContent is the correction this file exists for.
//
// RFC 9110 requires a 204 to carry no body. respondJSON used to marshal nil to
// "null" and write it, and net/http suppresses a 204's payload at the transport:
// so a real client saw an empty body while httptest.ResponseRecorder saw four
// bytes of "null", and nothing in the tree disagreed with the other. A handler
// reaching for respondJSON out of habit on its next 204 inherited the trap, and
// a handler-side fix would have left it in place for the handler after that.
//
// The assertion is on LENGTH, not on the string: a body of "" and a body of
// "null" differ in both, and "0 bytes" is the property a 204 has by definition.
func TestRespondJSONWritesNoBodyOnNoContent(t *testing.T) {
	rec := httptest.NewRecorder()

	respondJSON(rec, http.StatusNoContent, nil)

	if rec.Code != http.StatusNoContent {
		t.Fatalf("respondJSON(204) = %d, want 204", rec.Code)
	}
	if got := rec.Body.Len(); got != 0 {
		t.Errorf("a 204 wrote a %d-byte body %q, want 0 bytes: RFC 9110 says a 204 "+
			"carries no body, and net/http suppresses it at the transport so only the "+
			"recorder can see the difference", got, rec.Body.String())
	}
}

// TestRespondJSONWritesNoBodyOnNotModified is the same correction for the other
// bodyless status.
//
// lever has no 304 route today, and that is not the reason to skip it: 204 and
// 304 are the two statuses RFC 9110 declares bodyless, respondJSON special-cases
// both together, and a 304 route added later must not be able to inherit the
// half-fixed version of the function.
//
// WHAT IT SAYS ABOUT THE HEADER IS THE OTHER HALF OF THE CASE BELOW: the 304
// carries no Content-Type, and the 204 does.
func TestRespondJSONWritesNoBodyOnNotModified(t *testing.T) {
	rec := httptest.NewRecorder()

	respondJSON(rec, http.StatusNotModified, nil)

	if rec.Code != http.StatusNotModified {
		t.Fatalf("respondJSON(304) = %d, want 304", rec.Code)
	}
	if got := rec.Body.Len(); got != 0 {
		t.Errorf("a 304 wrote a %d-byte body %q, want 0 bytes: a 304 carries no body "+
			"either, and a validator answering one must not grow a payload", got, rec.Body.String())
	}
}

// TestRespondJSONKeepsTheContentTypeOnANoContent pins the half of the contract
// that is easy to break while fixing the other half: suppressing the BODY is not
// suppressing the HEADER.
//
// It is this package's contract that every response carrying a representation
// carries the one Content-Type — the 404 and the 405 included — so a client can
// parse any response without sniffing, and a 204 is inside that scope even though
// its body is suppressed. handlers_devices_test.go's 204 case pins the same header
// from the route's side; this pins it from the function's, where a fix to the body
// would most plausibly drop it.
func TestRespondJSONKeepsTheContentTypeOnANoContent(t *testing.T) {
	rec := httptest.NewRecorder()

	respondJSON(rec, http.StatusNoContent, nil)

	if got := rec.Header().Get("Content-Type"); got != jsonContentType {
		t.Errorf("a 204 answered Content-Type %q, want %q: suppressing a 204's body does "+
			"not mean suppressing its header, and every response carrying a representation "+
			"is this package's Content-Type contract", got, jsonContentType)
	}
}

// TestRespondJSONDoesNotTurnABodylessStatusIntoAFiveHundred is the reason the
// marshal is SKIPPED on 204 and 304 rather than merely discarded.
//
// respondJSON marshals before it writes any header, so a payload that cannot be
// encoded answers a plain 500 rather than a half-written response. On a bodyless
// status that is the wrong trade: the caller asked for "no content", nothing was
// going to reach the wire, and a payload nobody can serialise must not be able
// to turn it into a server error. Not marshalling makes that fall out for free —
// there is no error to handle — and this is the test that keeps it that way.
//
// The CONTENT-TYPE half of the loop was TIGHTENED, and the reason is stated here
// because it is a change to an existing case rather than an addition. The loop
// used to assert one Content-Type for both statuses, which pinned respond.go's
// single shared arm; RFC 9110 §8.6 says a 304's header block must not carry
// Content-Type, so the assertion is now per status and the two arms of respondJSON
// are what it reads. Nothing about the no-body or not-a-500 properties moved.
func TestRespondJSONDoesNotTurnABodylessStatusIntoAFiveHundred(t *testing.T) {
	for _, status := range []int{http.StatusNoContent, http.StatusNotModified} {
		rec := httptest.NewRecorder()

		respondJSON(rec, status, unmarshalablePayload(make(chan int)))

		if rec.Code != status {
			t.Errorf("respondJSON(%d, an unmarshalable payload) = %d (body %q), want %d: "+
				"a payload that cannot be marshalled must not become a 500 on a status "+
				"whose body is discarded anyway", status, rec.Code, rec.Body.String(), status)
		}
		if got := rec.Body.Len(); got != 0 {
			t.Errorf("respondJSON(%d) wrote a %d-byte body %q after failing to marshal, "+
				"want 0 bytes", status, got, rec.Body.String())
		}
		if got, want := rec.Header().Get("Content-Type"), wantContentTypeFor(status); got != want {
			t.Errorf("respondJSON(%d) answered Content-Type %q, want %q", status, got, want)
		}
	}
}

// TestRespondJSONKeepsNoContentTypeOnANotModified pins the other side of the
// asymmetry TestRespondJSONKeepsTheContentTypeOnANoContent pins, and it is the
// case that keeps the next conditional-GET route from inheriting a header RFC
// 9110 §8.6 says a 304 must not carry.
//
// A 304 stands in for a 200 whose representation was already fresh, and its header
// block is that 200's field set — ETag, Last-Modified and friends — so a
// Content-Type naming a JSON body that is by definition absent describes nothing.
//
// It reads as an exception to jsonContentType's contract only until the contract
// is read at its own scope: that const covers every response that carries a
// representation, and a 304 carries none. So this is the rule and not a waiver of
// it, which is why the message below no longer hedges about where the contract
// "stops".
func TestRespondJSONKeepsNoContentTypeOnANotModified(t *testing.T) {
	rec := httptest.NewRecorder()

	respondJSON(rec, http.StatusNotModified, nil)

	if got := rec.Header().Get("Content-Type"); got != "" {
		t.Errorf("a 304 answered Content-Type %q, want none: RFC 9110 §8.6 forbids "+
			"Content-Type on a 304, and this package's Content-Type contract is scoped "+
			"to responses that carry a representation, which a 304 does not",
			got)
	}
	// The control that keeps the assertion above from passing vacuously: the
	// response still happened.
	if rec.Code != http.StatusNotModified {
		t.Errorf("respondJSON(304) = %d, want 304", rec.Code)
	}
}

// wantContentTypeFor spells out which bodyless status carries this package's
// Content-Type, so the loop above reads one table instead of restating the rule.
// RFC 9110 §8.6: a 204 may carry one, a 304 must not.
func wantContentTypeFor(status int) string {
	if status == http.StatusNoContent {
		return jsonContentType
	}
	return ""
}

// TestRespondJSONStillFiveHundredsOnAnUnmarshalablePayloadAtAnotherStatus is the
// control for the case above, and it is what makes that case a CORRECTION rather
// than a general relaxation.
//
// A status that DOES carry a body keeps the original rule: marshal first, so a
// payload that cannot be encoded is a plain 500 and never a half-written
// response with a JSON Content-Type and a truncated body. Both arms of that
// trade have to be true at once, and this is the one that says the 204 fix did
// not swallow it.
func TestRespondJSONStillFiveHundredsOnAnUnmarshalablePayloadAtAnotherStatus(t *testing.T) {
	rec := httptest.NewRecorder()

	respondJSON(rec, http.StatusOK, unmarshalablePayload(make(chan int)))

	if rec.Code != http.StatusInternalServerError {
		t.Fatalf("respondJSON(200, an unmarshalable payload) = %d (body %q), want 500",
			rec.Code, rec.Body.String())
	}
	if got := rec.Body.Len(); got == 0 {
		t.Error("the 500 carried no body: a plain 500 with a JSON Content-Type and nothing " +
			"in it is the half-written response this ordering exists to avoid")
	}
}

// TestRespondJSONLeavesOtherStatusesAlone is the guard against reading the 204
// fix as "statuses with no content". A 201, a 202 or a 405 written through this
// function still marshals and still writes: only the two statuses RFC 9110
// declares bodyless are special-cased, and a future reader widening the list has
// to justify it here.
func TestRespondJSONLeavesOtherStatusesAlone(t *testing.T) {
	rec := httptest.NewRecorder()

	respondJSON(rec, http.StatusCreated, errorBody{Error: "created"})

	if rec.Code != http.StatusCreated {
		t.Fatalf("respondJSON(201) = %d, want 201", rec.Code)
	}
	if want := `{"error":"created"}`; rec.Body.String() != want {
		t.Errorf("a 201 wrote body %q, want %q: only 204 and 304 carry no body", rec.Body.String(), want)
	}
}

// TestRespondJSONStillWritesABodyForAStatusThatCarriesOne is the sanity case
// behind the whole file: every absence assertion above would pass vacuously
// against a respondJSON that wrote nothing at all. This one asserts a body IS
// written for a status that carries one, so the absences cannot be satisfied by
// a function that stopped responding.
func TestRespondJSONStillWritesABodyForAStatusThatCarriesOne(t *testing.T) {
	rec := httptest.NewRecorder()

	respondJSON(rec, http.StatusOK, struct {
		Name string `json:"name"`
	}{Name: "still-written"})

	if rec.Code != http.StatusOK {
		t.Fatalf("respondJSON(200) = %d, want 200", rec.Code)
	}
	if want := `{"name":"still-written"}`; rec.Body.String() != want {
		t.Errorf("body = %q, want %q: respondJSON stopped writing bodies, which would make "+
			"every absence assertion in this file pass without proving anything",
			rec.Body.String(), want)
	}
}
