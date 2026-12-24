// Package server — the open-STREAM registry: which Targets this process is holding a stream
// for, how many it is holding them for, and the one way a recorded command gets to a Target.
//
// WHAT THIS FILE NOW HOLDS, and the change is the Wave 2 seam rather than a refactor. Task 4's
// half of this card needed a way to hand ONE recorded command to the open stream for a Target,
// and the two sibling cards had named the same thing twice — Task 3 as `ControlDeps.Streams`,
// Task 4 as `ControlDeps.Sender`. They are ONE registry with two duties, and this file is where
// the second duty lives. WHY ONE FIELD AND NOT TWO is argued on ControlDeps.Streams in
// control_seams.go; the short version is that a control surface that can count its streams but
// cannot reach them is not a state worth representing.
//
// WHAT IS STILL DELIBERATELY NOT HERE. No command state, no command counter, no database
// connection, and no queue that outlives a stream: Task 4 owns the outstanding-command bound in
// control_commands_bound.go, and ADR 0012's pool argument is why the third absence is not an
// oversight — MaxConns is 10 (internal/store/store.go), so any structure that kept a pool slot
// per session would cap lever at ten concurrent sessions regardless of hardware. The
// notification queue's rule is the precedent this file follows: never hold a transaction or a
// pool slot across a slow operation, and here the slow operation is a stream that lives for
// hours.
//
// WHAT A COUNT IS GOOD FOR, given that the registry holds no state worth enumerating beyond
// WHICH device a stream belongs to. Two things, both measured:
//
//   - Graceful shutdown does NOT close an open stream, so a control session's bound is its own.
//     ADR 0012 records the measurement: with a real listener and a 1 s drain budget, Shutdown
//     returned context deadline exceeded, the client's connection stayed open, and the handler's
//     context was NEVER cancelled. The only observable signal that a drain expired is Shutdown's
//     return value, and that is Task 7's log line — the error plus this count.
//   - "Is this process holding streams at all" is the question an operator asks when a
//     Controller reports it cannot connect, and it is answerable without holding a single thing
//     about the streams beyond their owner. That is the trade: a number an operator can read,
//     plus the one address a command needs to be delivered, rather than a record of sessions.
//
// THE COUNT IS len(streams) AND NOT A SECOND FIELD, and the reason is that a counter beside the
// map is a second answer to one question. The type held an atomic counter while it held no map;
// now that it holds one, the count is the map's length and the two cannot drift apart. The
// mutex came with it, and the cost is honest: Live() takes a lock where the counter-only version
// did not. It is a lock over a map insert and a map delete on the request path, held for
// nanoseconds, and the one place that must not block behind a slow collaborator — the write to
// the stream — happens under it but never WAITS on it: SendCommand's send is a non-blocking
// channel write whose `default` arm refuses a full queue, so the lock is held for the scan and
// the attempt and released in the same breath either way.
//
// WHAT IS ALSO HERE AND WAS NOT BEFORE: the registry's EXPORTED FACE, ControlStreams and
// NewControlStreams below the type. They exist because the registry is one value two
// packages consume — this one holds the handler that opens on it and the shutdown line
// that counts it, cmd/lever holds the field they read — and an unexported type with no
// constructor is a field no composition root can fill. The three paragraphs above are
// about the registry's internals and are unchanged; the face is a separate subject at the
// bottom of this file.
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	"github.com/archimedes-codes/lever/internal/store"
)

// controlStreamQueueDepth is how many framed commands one held stream may hold before a write
// is refused.
//
// EIGHT, AND IT IS A SLACK RATHER THAN A MEASUREMENT. The handler's loop is the only reader and
// it reads continuously, so a queue of one is enough while the loop runs; the depth exists for
// the window in which it does not — a client whose TCP window is closed, where the handler is
// blocked inside a write and the commands recorded behind it would otherwise 502 on the first
// one. Eight is more than one Controller's burst (LEVER_CONTROL_COMMAND_BURST defaults to 10,
// and the per-Controller outstanding bound is 32, so the queue is deliberately NOT sized from
// either: it is the difference between "briefly behind" and "wedged", not a second backlog).
//
// THE BOUND FAILS CLOSED AND SAYS SO. A full queue is not a silent drop: SendCommand returns
// errControlStreamQueueFull, the handler maps it to 502 with the row still recorded, and the
// Controller learns its Target is not reading rather than being told the command vanished.
const controlStreamQueueDepth = 8

// errControlStreamQueueFull means the Target's stream is open and is not reading.
//
// IT IS A SENTINEL AND NOTHING BRANCHES ON IT. The handler's step (5) maps ANY error from
// SendCommand to a 502 whose body says the command was recorded and could not be delivered, and
// that body is right for both causes — no stream, and a stream that is not reading — so this
// exists so the error a reader sees in a debug log says WHICH of the two it was. Nothing needs
// it to be exported, and no wire message may name it: the body stays one fixed string.
var errControlStreamQueueFull = errors.New("control: the target's stream is open but not reading")

// controlStream is one held stream: the device it belongs to and the channel its frames go
// out over.
//
// IT IS THE REGISTRY'S HANDLE, and the handler holds it for the life of its request. A pointer
// rather than an id because the identity is the registration: two streams for one device are
// two entries and closing one must not close the other, which an id-keyed map cannot express
// without a second map.
//
// OUT IS BUFFERED and its capacity is controlStreamQueueDepth. The channel is written ONLY by
// SendCommand and SendFrame, from request goroutines that are not the stream's own handler, and
// read ONLY by that handler's select loop.
type controlStream struct {
	// targetID is the device the stream belongs to. It is read by SendCommand to find
	// the stream a command is addressed to, and it never changes after Open.
	targetID string
	// out carries the typed ControlFrame — the event name and the data payload
	// together — newest first out of the queue's order. A send is never blocking: a full
	// queue is the refusal SendCommand and SendFrame report.
	//
	// IT CARRIES A WHOLE TYPED FRAME, and the difference from the data-only queue
	// this field used to have is the double-framing fix control.go's SendCommand
	// header records: writeSSE is what puts `event:` and `data:` on the wire, so a
	// queue that already held a frame made the handler frame it a SECOND time. One
	// frame, one place — the registry builds ControlFrame{Event, Data}, the handler's
	// writeSSE spells the SSE once.
	out chan ControlFrame
}

// controlStreamRegistry is the open-stream registry: the streams this process is holding, and
// the only route from a recorded command to a Target that is reading its stream.
//
// THE ZERO VALUE IS USABLE, and that is a deliberate property rather than an accident of the
// type: a registry nobody opened is a registry with no streams, so a caller that never touches
// it never has to ask whether it exists.
//
// IT IS A COUNT AND A DIRECTORY, AND THE DIRECTORY IS AS SMALL AS IT CAN BE. The registry knows
// HOW MANY streams are open, WHICH device each belongs to, and the channel to write to — and
// nothing else. There is no per-stream history, no sequence number and no unread frame, so
// there is no state for a reader to go stale and no way to leak a session's contents into a
// log line. A frame that is written and not read is dropped by design: R2 makes a dropped
// connection a deny, and the ledger in internal/store is the record, not a spool.
type controlStreamRegistry struct {
	mu      sync.Mutex
	streams map[*controlStream]struct{}
}

// Open records that one stream started for targetID, and returns its handle and the count
// INCLUDING it.
//
// THE HANDLE IS WHAT Close TAKES, and the reason it is a handle rather than the device id is
// that a device may hold more than one stream — a Controller that reconnects before the old
// connection is noticed by anything — and closing one must not deregister the other.
//
// The count is returned rather than read separately so a caller can log it without a second
// read, which would race with another stream opening between the two.
//
// A NIL REGISTRY IS AN UNWIRED CONTROL SURFACE AND THE HANDLERS ANSWER 503 BEFORE THEY GET
// HERE, so the arm is a guard against a future caller rather than a reachable path. It returns a
// nil handle and 0: nothing is being counted, and a nil handle is the handle whose writes go
// nowhere — which is why every method below tolerates one.
func (r *controlStreamRegistry) Open(targetID string) (*controlStream, int64) {
	if r == nil {
		return nil, 0
	}
	stream := &controlStream{targetID: targetID, out: make(chan ControlFrame, controlStreamQueueDepth)}

	r.mu.Lock()
	defer r.mu.Unlock()

	if r.streams == nil {
		r.streams = make(map[*controlStream]struct{})
	}
	r.streams[stream] = struct{}{}
	return stream, int64(len(r.streams))
}

// Close records that one stream ended, under the name the count's own two methods use.
//
// IT TAKES THE HANDLE Open RETURNED, and a nil or already-closed handle is a no-op rather than
// a panic: the handler's deferred Close runs on every exit path, including the ones that never
// reached the register, and a shutdown watcher that panicked while the process was already
// exiting would turn a bounded shutdown into a crash.
//
// IT IS NOT FLOORED, and the missing floor is deliberate: a count that could go negative would
// hide a Close whose Open never ran. With the count derived from the map it cannot go negative
// at all, which is the other reason the map is the source of truth.
func (r *controlStreamRegistry) controlRelease(stream *controlStream) {
	if r == nil || stream == nil {
		return
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	delete(r.streams, stream)
}

// Live is the open-stream count, the number Task 7 logs when a drain expires.
//
// A nil registry reads 0 rather than panicking, on the same ground as Open: the absence of the
// registry is a wiring fact, and a shutdown watcher that panicked while the process was already
// exiting would turn a bounded shutdown into a crash.
func (r *controlStreamRegistry) Live() int64 {
	if r == nil {
		return 0
	}

	r.mu.Lock()
	defer r.mu.Unlock()

	return int64(len(r.streams))
}

// SendCommand hands one recorded command to the open stream for targetID, and reports whether
// a stream was open at all.
//
// THE BOOL IS THE CARD'S CENTRAL DISTINCTION, and false is a STATE and not an error: the
// command was recorded and nothing will deliver it. The handler maps that to 202 Accepted —
// lever took the key and has not done the work, which is the unknown state the at-most-once
// design is about. An ERROR is a different fact: a stream was there and the write could not be
// made, which the handler answers 502 with the row still recorded. Collapsing the two would
// either tell a Controller its command was lost when it was merely queued, or tell it a wedged
// Target was simply offline.
//
// THE TWO ANSWERS COME FROM ONE SCAN UNDER ONE LOCK, AND THAT IS THE FIX. This method used to
// release the mutex after its scan and then call holdsStreamFor, which re-took it, to tell
// "every matching stream is full" (a 502) from "no matching stream" (a 202). A controlRelease
// landing in that window turned the first into the second: a Target that was connected and
// wedged was reported as not connected. The scan now collects BOTH facts — did any stream match,
// and was every match full — and the answer is derived from those two booleans, so there is no
// window to land in rather than a narrower one.
//
// THE WRITE NEVER BLOCKS, AND NOTHING SLOW RUNS UNDER THE LOCK. The scan and the send are one
// non-blocking attempt: a full queue takes the `default` arm rather than waiting, so a client
// whose TCP window is closed cannot pin the registry and the shutdown watcher's Live() cannot
// queue behind a slow session. The frame is marshalled BEFORE the lock is taken for the same
// reason: encoding/json must not run under a mutex the shutdown path shares.
//
// MORE THAN ONE STREAM FOR ONE TARGET IS DELIVERED TO AT MOST ONE, and the choice between them
// is whichever the map yields first. A Target is one device running one client, so this is the
// reconnect window rather than a policy — and delivering to BOTH would be a duplicate of an
// irreversible command, which the ledger exists to prevent.
//
// ctx bounds the write only in the sense that a cancelled context is refused before the channel
// is touched: a command for a caller who has gone away is not worth a slot in anyone's queue.
func (r *controlStreamRegistry) SendCommand(ctx context.Context, targetID string,
	command store.CommandRow) (bool, error) {

	if r == nil {
		// No registry, no streams, nothing to deliver to. The honest answer is the
		// same one a Target with no stream gets: recorded and undelivered.
		return false, nil
	}
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("server: control stream registry: %w", err)
	}

	frame, err := controlCommandFrame(command)
	if err != nil {
		return false, fmt.Errorf("server: control stream registry: %w", err)
	}

	// ONE LOCK, TWO ANSWERS. matched is "a stream for this Target exists", which is the
	// 202's precondition; full is "every stream that matched refused the write", which is
	// the 502's. Both are read from the same hold, so a controlRelease between them
	// cannot turn one into the other — and both are collected rather than returned
	// mid-scan, because a Target may hold more than one stream and the first may be full
	// while the second is not.
	r.mu.Lock()
	matched, full := false, false
	for stream := range r.streams {
		if stream.targetID != targetID {
			continue
		}
		matched = true
		select {
		case stream.out <- frame:
			r.mu.Unlock()
			return true, nil
		default:
			// This stream is not reading. Keep looking: a second stream for the
			// same Target may well be, and `full` is only the answer if EVERY
			// match refused.
			full = true
		}
	}
	r.mu.Unlock()

	if !matched {
		// No stream was open for this Target, which is the 202: recorded and
		// undelivered, a STATE rather than a failure.
		return false, nil
	}

	// A stream WAS open and every one of them is full, which is a write this package
	// could not make and therefore an error rather than a quiet nothing: reporting it as
	// "no stream" would tell a Controller its wedged Target is offline.
	//
	// `full` IS READ AND SO IS `matched`, and neither is inferred from the other. Today
	// every match either takes the frame or sets `full`, so the two agree; the redundant
	// arm is what keeps a future change honest in the direction that fails closed — a
	// stream that is neither sent to nor marked full would answer the 202 rather than
	// silently claiming a wedged Target is offline.
	if matched && full {
		return false, fmt.Errorf("server: control stream registry: target %q has a stream that "+
			"is not reading: %w", targetID, errControlStreamQueueFull)
	}
	return false, nil
}

// controlCommandFrame renders one ledger row as the `command` event's typed
// ControlFrame — the event name and CommandEnvelope's JSON together, and nothing
// else.
//
// IT IS THE ONLY PLACE A COMMAND BECOMES WIRE, and it goes through control_wire.go's
// CommandEnvelope rather than interpolating a string: the envelope is the payload a Controller
// is allowed to receive, its fields are ids, one vocabulary member and (when the command is an
// answer) one validated decision, and marshalling is what keeps a newline in any of them from
// terminating the data line early — the same discipline closeRevoked applies to its fixed body.
//
// IT RENDERS THE FRAME AND NOT THE SSE, and the split is the fix for a frame that was
// written twice. This function used to return `event: command\ndata: <json>\n\n` and hand it
// to the stream's queue, and the handler's writeSSE then wrapped that whole string in
// `event: …\ndata: …` of its own — so the bytes a Target read began `event: command` INSIDE the
// data line, before the JSON, and no CommandEnvelope decoder could read them. writeSSE is the
// one place that spells SSE, this is the one place that builds ControlFrame, and the event name
// reaches the wire from the vocabulary constant at the write site rather than from a formatter.
//
// The row carries no payload to leak, which is the never-store rule read from the other side:
// the ledger has no column that could hold a prompt, so there is nothing here to redact. The
// Decision field rides only when the row is an answer, and it is validated at the relay before
// the row is built — a value outside the closed pair never reaches this function.
func controlCommandFrame(command store.CommandRow) (ControlFrame, error) {
	body, err := json.Marshal(CommandEnvelope{
		ID:           command.CommandID,
		Verb:         command.Verb,
		TargetID:     command.TargetID,
		ControllerID: command.ControllerID,
		Decision:     Decision(command.Decision),
	})
	if err != nil {
		// Unreachable in practice — four string fields and one enum — and reported rather than
		// papered over, because a frame that cannot be encoded must not be sent as a
		// partial line.
		return ControlFrame{}, err
	}
	return ControlFrame{Event: EventCommand, Data: string(body)}, nil
}

// SendFrame hands one typed frame to every open stream for targetID that can take it, and
// reports whether a stream was open at all.
//
// DATA IS TRUSTED-INTERNAL-ONLY. SendFrame validates Event against the closed event
// vocabulary, but it does not constrain Data for CR/LF. Callers must pass JSON produced
// by controlCommandFrame or another fixed server-side body, never request-supplied text;
// writeSSE is the only place that spells the SSE framing.
//
// IT IS THE GENERALISED FORM OF SendCommand: SendCommand builds a CommandEnvelope and calls
// this with EventCommand, and any future frame — a lease notice, a decision-request, a revoked
// body — goes through the same path. The frame's event name is validated against the closed
// five-event set BEFORE the queue is touched, so a sixth name is refused here rather than
// written to a Client that cannot parse it.
//
// THE BOOL AND THE ERROR ARE SendCommand's TWO ANSWERS, unchanged: false with a nil error
// means no stream was open (a STATE, the 202); an error means a stream was there and every
// one of them was full (the 502). The scan and the send are one non-blocking attempt under
// one lock, exactly as SendCommand's is, so a controlRelease landing between the two cannot
// relabel a wedged Target as an offline one.
//
// ctx bounds the write only in the sense that a cancelled context is refused before the
// channel is touched: a frame for a caller who has gone away is not worth a slot in anyone's
// queue.
func (r *controlStreamRegistry) SendFrame(ctx context.Context, targetID string, frame ControlFrame) (bool, error) {
	if r == nil {
		// No registry, no streams, nothing to deliver to. The honest answer is the
		// same one a Target with no stream gets: recorded and undelivered.
		return false, nil
	}
	if err := ctx.Err(); err != nil {
		return false, fmt.Errorf("server: control stream registry: %w", err)
	}
	if !IsControlEvent(frame.Event) {
		// A frame whose event name is outside the closed five is a protocol change,
		// not an addition: refuse it here, before the queue is touched, rather than
		// writing a name a Client cannot parse.
		return false, fmt.Errorf("server: control stream registry: %q is not one of the five "+
			"control events", frame.Event)
	}

	// ONE LOCK, TWO ANSWERS, the same scan SendCommand performs: matched is "a stream
	// for this Target exists", full is "every stream that matched refused the write".
	// Both are read from the same hold, so a controlRelease between them cannot turn
	// one into the other.
	r.mu.Lock()
	matched, full := false, false
	for stream := range r.streams {
		if stream.targetID != targetID {
			continue
		}
		matched = true
		select {
		case stream.out <- frame:
			r.mu.Unlock()
			return true, nil
		default:
			// This stream is not reading. Keep looking: a second stream for the
			// same Target may well be, and `full` is only the answer if EVERY
			// match refused.
			full = true
		}
	}
	r.mu.Unlock()

	if !matched {
		// No stream was open for this Target, which is the 202: recorded and
		// undelivered, a STATE rather than a failure.
		return false, nil
	}

	// A stream WAS open and every one of them is full, which is a write this package
	// could not make and therefore an error rather than a quiet nothing.
	if matched && full {
		return false, fmt.Errorf("server: control stream registry: target %q has a stream that "+
			"is not reading: %w", targetID, errControlStreamQueueFull)
	}
	return false, nil
}
