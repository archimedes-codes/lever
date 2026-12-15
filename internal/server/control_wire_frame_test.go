// The control surface's WIRE, asserted from the bytes a Target reads off a real socket.
//
// WHY THIS FILE EXISTS BESIDE THE CHANNEL-CONTENT PINS. The registry's queue and the
// handler's writer are two halves of one frame, and every earlier assertion in the package
// looked at only ONE of them: control_test.go and handlers_control_commands_test.go drained
// controlStream.out and checked what the queue held, while the framing tests read the opening
// comment frame off a socket. Neither sees the join, and the join is where the defect lived —
// controlCommandData's output was a WHOLE SSE frame and the handler handed it to writeSSE,
// which frames again, so a Target read `data: event: command` before the JSON and no
// CommandEnvelope decoder could read it.
//
// A test that reads the socket cannot be fooled by either half being right on its own.
package server

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/store"
)

// TestControlCommandArrivesOnTheWireAsOneFrame is the framing proof, and it is the assertion
// the double-framing defect reddens.
//
// WHAT IS READ IS THE WHOLE FRAME, and three claims come out of it:
//
//   - the frame OPENS with the `command` event name, so the vocabulary is still closed and a
//     command does not arrive under another name;
//   - the frame's `data:` line is a CommandEnvelope and NOT a frame nested inside a frame —
//     the decode is what proves it, because `event: command` sitting inside the data line
//     parses as an object with no such field and fails the id check;
//   - the four ids and the verb are the ones that were dispatched, so R4's client-issued key
//     reaches the Target rather than being regenerated on the way.
//
// THE OPENING COMMENT FRAME IS READ FIRST AND DISCARDED, because the handler writes it before
// it ever selects on the queue — a Client that connects and reads nothing is told the stream is
// open — and reading past it is what makes the second frame the command's.
//
// THE SEND IS MADE THROUGH THE REGISTRY AND NOT THROUGH THE DISPATCH ROUTE, and the reason is
// the fixture: newControlFixture's ledger double answers a POST with a row it never hands to
// the registry's stream, while the registry here IS the one the stream handler was opened
// against. What this case proves is the write path's framing, which is the half that broke.
func TestControlCommandArrivesOnTheWireAsOneFrame(t *testing.T) {
	f := newControlFixture(t)

	conn := openControlStream(t, f.srv)
	// The opening comment frame: read and discarded, as the comment above says.
	if _, err := readSSEEvent(conn, controlTestRecheckBudget); err != nil {
		t.Fatalf("reading the opening frame: %v", err)
	}

	row := store.CommandRow{
		CommandID:    "cmd-wire",
		UserID:       "user-a",
		TargetID:     controlTestDevice,
		ControllerID: controlDeviceA,
		Verb:         "decision",
	}
	delivered, err := f.streams.SendCommand(t.Context(), controlTestDevice, row)
	if err != nil {
		t.Fatalf("SendCommand returned an error: %v", err)
	}
	if !delivered {
		t.Fatal("SendCommand reported no stream for the Target whose stream this test opened")
	}

	frame, err := readSSEEvent(conn, controlTestRecheckBudget)
	if err != nil {
		t.Fatalf("reading the command frame: %v (read so far: %q)", err, frame)
	}

	if !strings.HasPrefix(frame, "event: "+EventCommand+"\n") {
		t.Errorf("the frame is %q, want it to open with the %q event: the vocabulary is "+
			"closed and a command that arrives under another name is a protocol change",
			frame, EventCommand)
	}

	// THE DATA LINE IS DECODED AND NOT SUBSTRING-SWEPT. A sweep for `"id":"cmd-wire"` passes
	// on the double-framed bytes too, because the nested `event: command` line still carries
	// the JSON behind it — which is exactly how the defect survived every pin in the package.
	// Decoding is what distinguishes "the data line IS the envelope" from "the data line
	// starts with another frame".
	data, ok := sseDataLines(frame)
	if !ok {
		t.Fatalf("the frame %q carries no `data:` line", frame)
	}
	var envelope CommandEnvelope
	if err := json.Unmarshal([]byte(data), &envelope); err != nil {
		t.Fatalf("the frame's data %q is not a CommandEnvelope: %v — this is the "+
			"double-framing shape, a frame nested inside a frame", data, err)
	}
	for _, want := range []struct{ field, got, wantValue string }{
		{"id", envelope.ID, "cmd-wire"},
		{"verb", envelope.Verb, "decision"},
		{"target_id", envelope.TargetID, controlTestDevice},
		{"controller_id", envelope.ControllerID, controlDeviceA},
	} {
		if want.got != want.wantValue {
			t.Errorf("the envelope's %s = %q, want %q: R4 keys a command on the "+
				"client-issued id, and the two ids are what scope it",
				want.field, want.got, want.wantValue)
		}
	}

	// AND THE FRAME CARRIES NO SECOND `event:` LINE, which is the same defect read from
	// the frame's own side rather than from the decoder's.
	if got := strings.Count(frame, "event:"); got != 1 {
		t.Errorf("the frame carries %d `event:` lines, want 1: %q — writeSSE is the only "+
			"place that spells the event name", got, frame)
	}
}

// sseDataLines returns a frame's `data:` payload and reports whether the frame had one.
//
// MULTIPLE data: LINES ARE JOINED WITH A NEWLINE, which is SSE's own rule rather than
// lever's: a payload that spans lines is one payload, and the join is what the spec tells a
// client to do. A frame with no data line answers ("", false) rather than an empty payload,
// because "there was none" and "there was an empty one" are different facts.
func sseDataLines(frame string) (string, bool) {
	var lines []string
	for _, line := range strings.Split(frame, "\n") {
		value, ok := strings.CutPrefix(line, "data:")
		if !ok {
			continue
		}
		lines = append(lines, strings.TrimPrefix(value, " "))
	}
	if len(lines) == 0 {
		return "", false
	}
	return strings.Join(lines, "\n"), true
}

// TestControlStreamOpeningFrameIsNotAGrammarViolation keeps the socket reader honest about
// the frame this file reads PAST. The opening frame is an SSE COMMENT, which is how a stream
// says "I am here" without inventing an event name the closed vocabulary does not carry — and
// if that ever changed to a real event, the command frame would move by one and the test above
// would report a framing failure whose cause was this one.
func TestControlStreamOpeningFrameIsNotACommand(t *testing.T) {
	f := newControlFixture(t)

	conn := openControlStream(t, f.srv)
	frame, err := readSSEEvent(conn, controlTestRecheckBudget)
	if err != nil {
		t.Fatalf("reading the opening frame: %v", err)
	}
	if strings.HasPrefix(frame, "event: "+EventCommand) {
		t.Errorf("the opening frame is a %q event (%q): it is meant to be a comment, and a "+
			"command-shaped first frame is indistinguishable from a command that arrived "+
			"before the Client asked for one", EventCommand, frame)
	}
	if strings.Contains(frame, "event: revoked") || strings.Contains(frame, EventRevoked) {
		t.Errorf("the opening frame already carries the %q event (%q): a Client that has "+
			"just connected must be told the stream is OPEN", EventRevoked, frame)
	}
}
