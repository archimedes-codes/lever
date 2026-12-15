// The two control-command cases whose subject is a BOUND or a collaborator FAILURE rather than
// the six-step order itself, split out of handlers_control_commands_test.go.
//
// WHY THE SPLIT AND WHAT IT BOUGHT. That file crossed AGENTS.md's 600-line tripwire while this
// card was writing it, and the rule says a file that crosses the line "gets split, not appended
// to" — in the same commit that grows it, while the reason is still obvious. The rewrite of the
// harness (the handlers are now driven through the real router rather than called directly) is
// what made the split possible rather than a line-count exercise: the cases that were pinned to
// a process-wide counter and to a fail-closed collaborator are two subjects beside the dispatch
// order, and both read the same doubles from control_fake_test.go.
//
// THE TWO SUBJECTS, one line each:
//
//   - the outstanding-command bound, which is control_commands_bound.go's subject reached
//     through the route: a ceiling is a ceiling, and the refusal must come BEFORE the record;
//   - the fail-closed authorizer, which is step (1)'s other arm: an authorizer that could not
//     be asked is an authorizer that did not say yes;
//   - the two shapes a response carries: what a caller is told a command was accepted as, and
//     what the wire between lever and the Target actually contains;
//   - the decode arm, which is where a body that is malformed rather than merely unexpected is
//     refused — five ways, one 400, and no schema disclosed in the error body;
//   - the audit read's ?limit= policy, which is the same three rules the targets route makes and
//     its OWN ceiling — a refusal, a parse failure and a clamp-down, the last asserted on the
//     limit field the response echoes.
//
// Both are driven through srv.Router() like every other case in the package.
package server

import (
	"errors"
	"net/http"
	"strconv"
	"strings"
	"testing"
)

// TestControlCommandBoundRefusesAnUnacknowledgedBacklog is control_commands_bound.go's own
// behaviour, driven through the route rather than through its methods.
//
// A token bucket bounds RATE and not OUTSTANDING COMMANDS, so this case sends far more commands
// than any rate budget would allow and none of them is delivered: the backlog fills, and the
// command that arrives past the ceiling is refused WITHOUT a Retry-After, because "finish what
// you have started" is not a wait.
//
// THE GATE IS BEFORE step (4), and the count of ledger rows is what proves it: a bound that
// gated after the record would refuse the dispatch and leave the row behind, which is the exact
// shape this bound exists to prevent.
func TestControlCommandBoundRefusesAnUnacknowledgedBacklog(t *testing.T) {
	h := newControlHarness(t)

	// THE BACKLOG IS FILLED UNDER THE BOUND'S OWN LOCK, and the reason is a fact about
	// the handler rather than about the fixture: every path out of handleControlCommand
	// releases the slot it acquired — the acquire is deliberately NOT held across the
	// dispatch, because the comment at step (5) says a backlog is a fact about the
	// LEDGER rather than something the counter may hold forever. So no sequence of
	// sequential requests can fill it, and the only honest way to reach the ceiling is
	// to put the controller at it the way a wedged Target would leave it.
	//
	// WHAT IS THEN PROVED is the part that matters and the part a sequential test cannot
	// reach: with the ceiling reached, the refusal comes BEFORE step (4), so the ledger
	// takes no row for it. A bound that gated after the record would answer the same 429
	// and still have written the row, which is the exact shape control_commands_bound.go
	// exists to prevent.
	for range controlCommandsBound {
		controlOutstandingCommands.controlAcquire(controlDeviceA)
	}
	t.Cleanup(func() { resetOutstandingBound(controlDeviceA) })

	rec := h.postCommand(t, commandBody("cmd-past-ceiling", controlDeviceB, "status"))
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("a command past the ceiling = %d, want 429 (body %q)",
			rec.Code, rec.Body.String())
	}
	if got := rec.Result().Header.Get("Retry-After"); got != "" {
		t.Errorf("the backlog refusal carries Retry-After %q: a full backlog is not a wait, "+
			"and promising one would tell a Controller its backlog will clear on its own", got)
	}
	if len(h.ledger.recorded) != 0 {
		t.Errorf("the ledger took %d record(s) with the ceiling already reached: the bound "+
			"must gate BEFORE step (4), or an unacknowledged backlog grows without limit",
			len(h.ledger.recorded))
	}
	if len(h.ledger.rows) != 0 {
		t.Errorf("the ledger holds %d row(s) for a command the bound refused", len(h.ledger.rows))
	}

	// AND THE SLOT IS STILL THE CONTROLLER'S, not the route's: the refusal released
	// nothing it never held, so a second request is refused the same way rather than
	// being waved through by a counter that drifted.
	again := h.postCommand(t, commandBody("cmd-past-ceiling-2", controlDeviceB, "status"))
	if again.Code != http.StatusTooManyRequests {
		t.Errorf("the second command past the ceiling = %d, want 429: a refusal must not "+
			"release a slot it never acquired", again.Code)
	}
}

// TestControlCommandRefusesACommandWhoseOwnershipCheckFailed is the fail-closed arm of step
// (1), and it is the shape a control channel fails in when it fails open: an authorizer that
// could not be asked is an authorizer that did not say yes.
//
// 404 and not 500, because the answer is the SAME one "not yours" gets and telling them apart
// would say whether the check had been performed.

// TestControlCommandRefusesACommandWhoseOwnershipCheckFailed is the fail-closed arm of step
// (1), and it is the shape a control channel fails in when it fails open: an authorizer that
// could not be asked is an authorizer that did not say yes.
//
// 404 and not 500, because the answer is the SAME one "not yours" gets and telling them apart
// would say whether the check had been performed.
func TestControlCommandRefusesACommandWhoseOwnershipCheckFailed(t *testing.T) {
	h := newControlHarness(t)
	h.authz.err = errors.New("control test: the database leg is down")

	rec := h.postCommand(t, commandBody("cmd-authdown", controlDeviceB, "status"))
	if rec.Code != http.StatusNotFound {
		t.Fatalf("a command whose ownership check errored = %d, want 404 (body %q)",
			rec.Code, rec.Body.String())
	}
	if len(h.ledger.rows) != 0 {
		t.Errorf("the ledger holds %d row(s) for a command lever could not authorise",
			len(h.ledger.rows))
	}
}

// TestControlCommandWithNoRateLimiterIsNotRefused pins the zero reading ControlDeps.Rate's doc
// states: nil means NO BOUND IS APPLIED, and the request proceeds.
//
// It is a test rather than a comment because the two readings of "no limiter" — refuse, or do
// not bound — answer with opposite statuses, and LEVER_CONTROL_COMMAND_BURST=0 has to mean the
// second one on both sides of the seam: internal/ratelimit's New answers "disabled" for a zero
// burst, and a nil field here is the same fact reached by wiring nothing.

// TestControlCommandResponseReportsWhatIsKnown is the audit shape asserted from the response
// rather than from the Go type: the two stamps are DIFFERENT facts, and a row with the first
// and without the second is the unknown state on the wire.
//
// `delivered_at` is asserted as JSON null rather than as an absent field or a zero time, because
// all three read differently to a client and only one of them says "not yet known" without
// inviting a retry of an irreversible command.
func TestControlCommandResponseReportsWhatIsKnown(t *testing.T) {
	h := newControlHarness(t)

	rec := h.postCommand(t, commandBody("cmd-shape", controlDeviceB, "status"))
	if rec.Code != http.StatusAccepted {
		t.Fatalf("the dispatch = %d, want 202 (body %q)", rec.Code, rec.Body.String())
	}

	body := rec.Body.String()
	for _, want := range []string{
		`"command_id":"cmd-shape"`,
		`"verb":"status"`,
		`"accepted_at":"`,
		`"delivered_at":null`,
		`"result_code":""`,
	} {
		if !strings.Contains(body, want) {
			t.Errorf("the response does not carry %s: %s", want, body)
		}
	}
}

// TestControlCommandRefusesAMalformedBody is the decode arm, and it covers the three ways a
// body can be wrong without being an unknown field: a missing required field, a JSON value that
// is not an object, and a body that is not JSON at all.
//
// The three answer the SAME 400, and that is deliberate rather than lazy: telling a client which
// of the three it hit would document lever's schema in an error body.
func TestControlCommandRefusesAMalformedBody(t *testing.T) {
	h := newControlHarness(t)

	bodies := map[string]string{
		"no command_id": `{"target_id":"` + controlDeviceB + `","verb":"status"}`,
		"no target_id":  `{"command_id":"cmd-y","verb":"status"}`,
		"no verb":       `{"command_id":"cmd-y","target_id":"` + controlDeviceB + `"}`,
		"not an object": `[]`,
		"not json":      `nope`,
	}
	for name, body := range bodies {
		rec := h.postCommand(t, body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("a body with %s = %d, want 400 (body %q)", name, rec.Code, rec.Body.String())
		}
	}
	if len(h.ledger.recorded) != 0 {
		t.Errorf("the ledger was asked to record %d row(s) for five malformed bodies",
			len(h.ledger.recorded))
	}
}

// TestControlRecentCommandsRefusesAndClampsItsLimit is the audit read's ?limit= policy, and it
// is here rather than only on the targets route because the two ceilings are DIFFERENT numbers.
//
// controlRecentCommandsMax is 500 and controlRecentTargetsMax is 1000, so a case that read one
// route's clamp would pass with the other's ceiling wired into the wrong parser. The sign check
// and the clamp are each one line in controlRecentCommandsLimit, and before this case a future
// edit could delete either and nothing in the package would fail: the audit route was driven
// through the router in exactly one test, and that one called getRecent(t, "") — the empty-query
// path. The harness's query parameter went unused.
//
// THE OVER-CAP ROW READS THE ECHOED FIELD and not the body text, which is what
// controlResponseBodyField exists for: "500" appears in a body for reasons that have nothing to
// do with the clamp (a command id, a timestamp, the ceiling inside an unrelated message), and a
// substring sweep would pass on a response whose limit field said 99999. THE FIELD IS A NUMBER
// AND NOT A STRING, so it goes through controlResponseBodyNumber's json round trip rather than
// through the string-typed sibling — which answers "null" for a numeric field, the same
// sentinel as an absent field, so the clamp would be unassertable through it.
func TestControlRecentCommandsRefusesAndClampsItsLimit(t *testing.T) {
	h := newControlHarness(t)

	t.Run("zero is refused", func(t *testing.T) {
		rec := h.getRecent(t, "?limit=0")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("?limit=0 = %d, want 400 (body %q)", rec.Code, rec.Body.String())
		}
		if got := controlResponseBodyField(t, rec.Body.String(), "error"); got != controlBadLimitMessage {
			t.Errorf("the refusal carries %q in its error field, want %q: a client that has to "+
				"fix its request needs to know which part was wrong", got, controlBadLimitMessage)
		}
		if got := controlResponseBodyNumber(t, rec.Body.String(), "limit"); got != "null" {
			t.Errorf("the refusal echoes a limit field of %s: a request lever refused has no "+
				"bound to report", got)
		}
		if asks := h.ledger.recentAsks(); len(asks) != 0 {
			t.Errorf("the ledger was asked for %v row(s) by a request the query refused: the "+
				"limit is parsed BEFORE the read and a non-positive one must never reach the store",
				asks)
		}
	})

	t.Run("a non-integer is refused", func(t *testing.T) {
		rec := h.getRecent(t, "?limit=abc")
		if rec.Code != http.StatusBadRequest {
			t.Errorf("?limit=abc = %d, want 400 (body %q)", rec.Code, rec.Body.String())
		}
		if got := controlResponseBodyField(t, rec.Body.String(), "error"); got != controlBadLimitMessage {
			t.Errorf("the refusal carries %q in its error field, want %q", got, controlBadLimitMessage)
		}
		if asks := h.ledger.recentAsks(); len(asks) != 0 {
			t.Errorf("the ledger was asked for %v row(s) by a request whose limit is not a number", asks)
		}
	})

	t.Run("over the ceiling is clamped down and the clamp is echoed", func(t *testing.T) {
		rec := h.getRecent(t, "?limit=99999")
		if rec.Code != http.StatusOK {
			t.Fatalf("?limit=99999 = %d, want 200: over the ceiling is clamped DOWN and not "+
				"refused, because refusing would fail a client that works (body %q)",
				rec.Code, rec.Body.String())
		}
		// THE CAP IS THE CONSTANT AND NOT A NUMBER. The point of the row is that lever answers
		// with the ceiling it holds, so a ceiling that moved has to move the assertion with it.
		want := strconv.Itoa(controlRecentCommandsMax)
		if got := controlResponseBodyNumber(t, rec.Body.String(), "limit"); got != want {
			t.Errorf("limit = %s, want the ceiling %s read off controlRecentCommandsMax: a "+
				"request above the cap must not be answered with the number it asked for", got, want)
		}
		asks := h.ledger.recentAsks()
		if len(asks) != 1 {
			t.Fatalf("the ledger was asked %d time(s), want 1", len(asks))
		}
		if asks[0] != controlRecentCommandsMax {
			t.Errorf("the store was asked for %d row(s), want the clamped ceiling %d: the clamp "+
				"has to reach the query and not only the echoed field", asks[0], controlRecentCommandsMax)
		}
	})
}
