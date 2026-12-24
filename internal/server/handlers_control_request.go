// Package server — the control surface's request decoding and error mapping: the bounded body
// reader, the ?limit= parser, the body-failure status mapper and the log scrubber. Helpers,
// named for their subject and split out of handlers_control_presence.go.
//
// WHY THIS IS A FILE AND NOT THE BOTTOM OF THE PRESENCE FILE. The control surface has four
// route files and a FIFTH subject no one of them owns: the decode-and-log plumbing every route
// reaches through. That plumbing used to live under a section marker at the bottom of
// handlers_control_presence.go, and it stayed there for a stated reason — "this file is the one
// a reader meets first", against a leak that "a helper that moved would be one more file for a
// leak sweep to miss". Both halves of that answer stopped holding: the set outgrew the two files
// the section named, because handlers_control_recent.go and handlers_control_stream.go reach into
// it too, and the section grew a paragraph each time it stopped being true — which is what a
// comment has to do when the file it describes is no longer the whole story. A reader meets one
// file per subject now.
//
//   - THE SUBJECT IS THE REQUEST, not the lease. Nothing here reads a lease, a ledger or a
//     stream: it answers "was this request well-formed, and if not what status and what log
//     line". The control routes ask the same questions of their bodies, so they share the answer.
//   - THE ?limit= RULES LIVE IN ONE PARSER AND ONE ROUTE RE-STATES NOTHING. Both
//     ?limit= routes go through controlLimitFromQuery, which holds absent-is-the-default
//     and non-positive-is-refused; the CALLER owns its own ceiling and clamps over the
//     ceiling DOWN, in two lines on top. What must not drift is the rules, and two
//     callers of one parser body is what makes that a fact rather than an agreement
//     between two readers.
//   - WHAT STAYS IN THE TARGETS FILE is the relist: its wire types, handler,
//     ceiling and controlTargetsLimit. The beat/release subject stays in
//     handlers_control_presence.go.
//   - WHAT STAYS IN THE COMMANDS FILE is the dispatch subject: the verb set, the two command wire
//     types, that route's message block, the outstanding bound and the fail-closed ownership
//     helper.
//
// THE DEFAULTS TRAVEL WITH THE PARSER, and each route keeps its own CEILING and nothing
// else. controlDefaultLimit is declared right beside controlLimitFromQuery below because it
// is what the parser answers with when the query names none. The audit route names its own
// default once more as controlRecentCommandsDefault — an ALIAS of this constant, not a second
// spelling of it — so a reader of either route finds the number where the route is; the
// targets route reads controlDefaultLimit directly, and the default it used to spell for
// itself was a second 100 that no route ever read. The ceilings are the per-route policy and
// stay where they are declared: controlRecentTargetsMax is 1000, controlRecentCommandsMax is
// 500, and each bounds a different thing.
package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
)

// controlLimitFromQuery is the ?limit= parser BOTH control routes call, and it is WHERE
// THE THREE RULES LIVE rather than in the two callers: absent is the default, a
// non-positive value is refused, and a value over a ceiling is clamped DOWN by the caller
// that owns the ceiling.
//
// MEASURED, the sharing is two callers and not one: `grep -rn "controlLimitFromQuery("
// internal/server/*.go | grep -v '^.*://'` finds this definition plus
// handlers_control_recent.go's controlRecentCommandsLimit and
// handlers_control_targets.go's controlTargetsLimit — three hits, one definition, two
// callers. An earlier version of this doc said "both control routes share" while
// controlTargetsLimit re-implemented the same three rules inline, which made the sentence
// false and left the rules written twice; the inline copy is now gone, so the claim is the
// code.
//
// It answers (limit, ok), and ok is FALSE for a value that is present and unusable: the
// caller answers controlBadLimitMessage without seeing a parse error, because naming the
// offending value in a body would be naming the caller's own query back at it for nothing.
//
// controlTargetsLimit and controlRecentCommandsLimit keep their own ceiling and are two
// lines each on top of this. What they must NOT do is drift on the rules above, and one
// parser body is what makes that a fact rather than an agreement between two readers.
func controlLimitFromQuery(r *http.Request) (int, bool) {
	value := strings.TrimSpace(r.URL.Query().Get("limit"))
	if value == "" {
		return controlDefaultLimit, true
	}
	parsed, err := parseControlInt(value)
	if err != nil || parsed <= 0 {
		return 0, false
	}
	return parsed, true
}

// controlDefaultLimit is the ?limit= both control ?limit= routes answer with when the
// query names none.
//
// ONE VALUE AND NOT TWO, which is a deliberate collapse rather than a coincidence:
// both routes once carried their own 100, and a default is not a policy anyone argues
// about the way a ceiling is. The collapse removed the duplicate spelling entirely —
// controlRecentCommandsDefault is now an ALIAS of this constant rather than a second
// 100, and controlRecentTargetsDefault is gone. The targets route reaches the default
// through controlLimitFromQuery rather than naming it, which is the whole reason it has
// no constant of its own: its old literal was a second spelling of 100 that no route
// read. The two ceilings stay SEPARATE (controlRecentTargetsMax 1000,
// controlRecentCommandsMax 500) because they bound different things — leases in memory
// and rows on a ledger — and each says so where it is declared.
const controlDefaultLimit = 100

// parseControlInt reads a signed integer out of a query value.
//
// It exists so controlLimitFromQuery reads as a policy — absent is the default,
// non-positive is refused, over the ceiling is clamped — rather than as a
// strconv call with three checks around it. The offending value is NOT named in the
// wrap's text: the caller answers a fixed 400 anyway, and the value is the caller's
// own query string. controlLimitFromQuery is its only caller, so that answer is never
// surfaced as text at all — the wrap exists for the error's own shape, not for a log
// line.
func parseControlInt(value string) (int, error) {
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("server: control integer %q is not a whole number", value)
	}
	return parsed, nil
}

// respondControlDecodeError maps a body failure to its one status: 413 over the
// bound, 400 for every other way a body can be wrong.
//
// THE TWO ARE NOT COLLAPSIBLE and the tree has both precedents —
// respondNotificationDecodeError takes the 413 arm and handlePairingClaim folds it
// into a 400. This surface takes the 413 arm, on the notifications' stated ground
// that a body over the bound is a distinct client fact and folding it into a 400
// hides a version skew behind a syntax error.
func respondControlDecodeError(w http.ResponseWriter, err error) {
	if errors.Is(err, errControlTLSSPKIPinInvalid) || errors.Is(err, errControlTLSSPKIPinTooLarge) {
		respondError(w, http.StatusBadRequest, controlTLSSPKIPinRequiredMessage)
		return
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		respondError(w, http.StatusRequestEntityTooLarge, controlTooLargeMessage)
		return
	}
	respondError(w, http.StatusBadRequest, controlMalformedBodyMessage)
}

// decodeControlBeatBody reads the beat's bounded body. The pin has its own exact
// length rule: an oversized pin is a malformed field and must answer 400, while
// the shared control-body bound still answers 413 for other oversized bodies.
// The overflow pre-scan is bounded by the shared control limit; it never retains or
// logs the request body beyond that bound.
func decodeControlBeatBody(body io.ReadCloser, target any) error {
	limited := http.MaxBytesReader(nil, body, maxControlBeatBodyBytes)
	data, err := io.ReadAll(limited)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) && controlTLSSPKIPinValueOversized(data) {
			return errControlTLSSPKIPinTooLarge
		}
		return err
	}
	decoded := json.NewDecoder(bytes.NewReader(data))
	decoded.DisallowUnknownFields()
	if err := decoded.Decode(target); err != nil {
		return fmt.Errorf("server: decode control body: %w", err)
	}
	if decoded.More() {
		return fmt.Errorf("server: decode control body: %w", errTrailingControlData)
	}
	return nil
}

// controlTLSSPKIPinValueOversized reports whether the bounded, truncated body
// contains an oversized tls_spki_pin_sha256 value. The key alone is not enough: a
// valid pin followed by oversized lan_addrs or will data has crossed the shared
// body bound, but its pin is complete and must keep the ordinary 413 answer.
//
// The scan is deliberately small and syntax-aware: it reads JSON field names and
// string values and only inspects the bounded prefix. An overlong value is a pin
// validation failure even when its closing quote is present; a value cut off at
// the bound is also a pin failure only when the available value already exceeds
// the exact wire format's length.
func controlTLSSPKIPinValueOversized(data []byte) bool {
	decoded := json.NewDecoder(bytes.NewReader(data))
	token, err := decoded.Token()
	if err != nil || token != json.Delim('{') {
		return false
	}
	for decoded.More() {
		token, err = decoded.Token()
		if err != nil {
			return false
		}
		key, ok := token.(string)
		if !ok {
			return false
		}

		// Token leaves the offset immediately after the key. Skip the colon and
		// whitespace to locate the value without reading beyond the bounded data.
		valueAt := int(decoded.InputOffset())
		for valueAt < len(data) && isControlJSONSpace(data[valueAt]) {
			valueAt++
		}
		if valueAt < len(data) && data[valueAt] == ':' {
			valueAt++
			for valueAt < len(data) && isControlJSONSpace(data[valueAt]) {
				valueAt++
			}
		}
		if valueAt >= len(data) || data[valueAt] != '"' {
			return false
		}

		var value json.RawMessage
		err = decoded.Decode(&value)
		if key != "tls_spki_pin_sha256" {
			if err != nil {
				return false
			}
			continue
		}
		if err == nil {
			var encoded string
			if json.Unmarshal(value, &encoded) != nil {
				// A non-string or malformed pin is not an oversized pin value.
				continue
			}
			if len(encoded) > len(controlTLSSPKIPinPrefix)+controlTLSSPKIPinEncodedLength {
				return true
			}
			continue
		}
		if !errors.Is(err, io.ErrUnexpectedEOF) || valueAt >= len(data) || data[valueAt] != '"' {
			return false
		}
		// The string is cut off at the bound. It is oversized only when the
		// available content already exceeds the exact pin wire length.
		return len(data)-valueAt-1 > len(controlTLSSPKIPinPrefix)+controlTLSSPKIPinEncodedLength
	}
	return false
}

func isControlJSONSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

// maxControlBeatBodyBytes is the SAME bound as the other control routes. The
// beat decoder reads at most this many bytes so an oversized pin can be
// classified without weakening the existing body contract.
const maxControlBeatBodyBytes = maxControlBodyBytes

var errControlTLSSPKIPinTooLarge = errors.New("server: TLS pin is too large")

// decodeControlBody reads one bounded body into target, refusing everything the
// control surface's contract does not allow.
//
// THE SAME THREE RULES THE NOTIFICATIONS ROUTE'S DECODER MAKES, and they are the
// rules this surface needs rather than a second opinion:
//
//   - DisallowUnknownFields, so a key the handler does not declare is a 400. On a
//     surface whose bodies are an id pair and a vocabulary word, an unknown key is
//     either a version skew or a probe for a field this handler never reads — and a
//     `prompt` or `args` key is BOTH, which is the reason the bound below is 512.
//   - decoded.More() refuses a second JSON value rather than discarding it.
//   - http.MaxBytesReader's first argument is deliberately NIL, on
//     readSyncPushBody's stated ground: the writer argument ties the bound to the
//     connection by asking it to CLOSE it on overflow, and this surface answers 413
//     WITH A BODY — a closed connection would make that body undeliverable. The
//     bound is unchanged and the read still fails with *http.MaxBytesError at the
//     same byte.
//
// body is an io.ReadCloser and not an io.Reader because http.MaxBytesReader takes
// one; net/http owns r.Body and it is never closed here, on handlePairingClaim's
// rule.
func decodeControlBody(body io.ReadCloser, target any) error {
	decoded := json.NewDecoder(http.MaxBytesReader(nil, body, maxControlBodyBytes))
	decoded.DisallowUnknownFields()
	if err := decoded.Decode(target); err != nil {
		// io.EOF is what a Decode on an ABSENT body returns. It is not a syntax
		// error anyone can act on, but it is still the same 400: there is no
		// request to carry out.
		return fmt.Errorf("server: decode control body: %w", err)
	}
	if decoded.More() {
		return fmt.Errorf("server: decode control body: %w", errTrailingControlData)
	}
	return nil
}

// maxControlBodyBytes bounds one request body on every control route.
//
// 512 is maxNotificationBodyBytes' number and it is the right class for a body
// whose whole payload is an id pair and one vocabulary word: the largest body on
// this surface is the command's, at roughly 150 bytes with generous indentation.
// The bound exists so a device cannot make lever read an arbitrary amount of memory
// per request, and it is deliberately small enough that a body carrying a PROMPT
// would not fit — which is the never-store rule enforced at the wire rather than
// only argued in a comment.
const maxControlBodyBytes = 512

// errTrailingControlData means a second JSON value followed the first.
//
// It is UNEXPORTED and no caller branches on it: respondControlDecodeError answers
// ONE 400 for every body failure and ONE 413 for the size one, so this exists so the
// wrap a reader sees says which of the failures it was. Nothing needs a sentinel in
// the AGENTS.md sense.
var errTrailingControlData = errors.New("the control body carries a second JSON value")

// The control-surface messages the decode answers with, and not the routes'.
//
// Each names a fact no other message in either route file states, on the ground
// handlers_sync.go's message block gives for its own. The rest of the control surface's
// client-visible messages stay with their routes: the presence routes' are in
// handlers_control_presence.go and the command routes' are in handlers_control_commands.go.
// They travel together because each one is what a helper here returns, and a message
// separated from the failure it answers is a message a future edit cannot audit.
const (
	// controlInternalMessage is the catch-all on both files. The underlying error
	// is logged through errLogControlFailed and never sent.
	controlInternalMessage = "the control request could not be completed"
	// controlMalformedBodyMessage answers every way a body can be wrong: absent,
	// unparseable, not an object, carrying trailing data, carrying an unknown key,
	// or carrying a field that is missing or empty. ONE message for all of them,
	// on notifyMalformedMessage's stated rule — telling a client which keys the
	// handler knows would document lever's schema in an error body.
	controlMalformedBodyMessage = "the request body must be a JSON object of known fields"
	// controlTooLargeMessage answers a body over maxControlBodyBytes. 413 and not
	// 400, on the notifications' stated ground: a body over the bound is a distinct
	// client fact and folding it into a 400 hides a version skew behind a syntax
	// error.
	controlTooLargeMessage = "the control request is too large"
	// controlBadLimitMessage answers a ?limit= that is present and unusable — not
	// an integer, or not positive. Its own message rather than the malformed-body
	// one, on syncTooManyRecordsMessage's ground: the query is not a body, and a
	// client that has to fix its request needs to know which part was wrong.
	//
	// BOTH ?limit= ROUTES ANSWER WITH IT. controlTargetsLimit and
	// controlRecentCommandsLimit have their own ceilings — 1000 and 500 — and one
	// refusal for a bad query, because the client's mistake is the same mistake
	// whatever route it made it on. controlTargetsLimit's half of that sentence is
	// now structural rather than aspirational: it calls controlLimitFromQuery and
	// returns the valueless errControlBadLimitQuery, so neither route can invent a
	// message or name a value here.
	controlBadLimitMessage = `the "limit" query parameter must be a positive integer`
)

// errLogControlFailed is the one thing between a collaborator error and the log line
// on every failure arm of both control files — errLogNotifyFailed's and
// errLogSyncFailed's shape: a fixed subject plus the error's TYPE with %T, and none
// of its text.
//
// IT IS A FOURTH COPY RATHER THAN AN IMPORT, for the reason handlers_sync.go's gives
// about the first three: what must not drift is the BEHAVIOUR (log the TYPE, never
// the text), not the helper.
//
// THE LEAK IT ANSWERS IS THIS SURFACE'S OWN AND IT IS NOT A SECRET. A driver error
// from RecordCommand wraps the command id and a statement fragment; an error from
// the registry wraps nothing but a cancelled context. Neither is a credential —
// device tokens and pairing codes never reach these routes — and the type-only form
// is still the right one, because a command id is a client-issued key whose
// existence is worth logging in the aggregate and not worth printing.
//
// IT IS NOT ONLY FOR THE COMMANDS FILE. handleControlStream's recheck arm reaches
// it too, and that is the arm the ground was written for: RecheckTarget's error is
// cmd/lever's `fmt.Errorf("lever: read device ownership: %w", err)` over a pgx
// driver error, whose text can name a table, and the arm runs on a per-stream TIMER
// rather than per request.
func errLogControlFailed(err error) error {
	return fmt.Errorf("control: %T", err)
}
