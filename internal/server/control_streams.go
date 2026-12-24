// Package server — the open-stream registry's EXPORTED FACE: the interface
// ControlDeps.Streams is typed by, and the constructor the composition root calls to
// fill it.
//
// WHY THIS IS A FILE OF ITS OWN, and the reason is a tripwire rather than a preference.
// control.go holds the registry — its map, its mutex, its two duties (a count for the
// shutdown log and the only route from a recorded command to a Target that is reading) —
// and it crossed AGENTS.md's 600-line breakpoint in the commit that gave this package an
// exported face for it. The rule for a file about to be grown is a split in the same
// commit, and the seam taken is the one that reads best from both sides: the face below is
// a DIFFERENT SUBJECT from the mechanism it exposes. Nothing in control.go's reader needs
// to know how the interface is spelled in order to follow a stream's lifecycle, and the
// composition root's reader needs exactly this file and nothing else.
//
// WHAT THE FACE IS FOR, in one sentence: cmd/lever has to be able to BUILD the set
// ControlDeps holds, and before this file existed it could not, because the field's type
// was an unexported struct with no constructor.
package server

import (
	"context"

	"github.com/archimedes-codes/lever/internal/store"
)

// ControlStreams is the open-stream registry as the rest of the program sees it, and the
// concrete type behind it is control.go's *controlStreamRegistry. The compile-time pin at
// the bottom of this file is what keeps the two from drifting: the constructor's value is
// named here so the mismatch is a build failure in this file rather than a 503 at runtime.
//
// (The interface's own rationale follows.)
//
// IT EXISTS BECAUSE THE COMPOSITION ROOT HAS TO BE ABLE TO BUILD THE SET. ControlDeps'
// own doc argued that the registry is a FIELD rather than something the handler
// constructs — there is exactly one per process, so the count is the count and the
// delivery target is the same registry the count came from — and then named the cost of
// that decision: the concrete type is unexported, so cmd/lever could not NAME the field's
// type and the one line that fills it was unreachable from the package that owns wiring.
// That is the gap this type closes. NewControlStreams hands the composition root a value
// it can assign to Deps.Control.Streams, the stream handler opens on the value it is
// GIVEN rather than building its own, and the count server.go logs when a drain expires
// is a count of real streams rather than of an absent registry.
//
// WHY AN INTERFACE AND NOT THE EXPORTED STRUCT. Two reasons, and a third that was
// weighed and dropped.
//
//   - The internals stay private. Exporting controlStreamRegistry would export
//     controlStream with it — the type carrying the channel a command rides in on — and
//     hand every outside caller the ability to hold a stream it did not open and write to
//     it. An interface with a closed method set is the narrower door.
//   - The concrete type keeps its NIL-SAFE ZERO VALUE, which is what lets
//     TestControlStreamRegistryNilIsZeroAndNotAPanic stay true and what makes the nil
//     state below a fact rather than a discipline. An interface field can hold nil too,
//     and a nil ControlStreams is still answered by the same nil-safe methods.
//   - "The method set is only the handful of things an outside reader needs" was the
//     third reason and it does NOT survive contact with the registry: the four methods
//     below are the whole of it — the registry's fifth method, the one that told a full
//     queue apart from no stream, is gone because SendCommand now derives both answers
//     from one scan under one lock. The narrower door is real, it is just narrower about
//     the HANDLE than about the method count, and saying so is better than claiming an
//     economy this type does not have.
//
// THE METHOD SET IS CLOSED OVER THE TWO CONSUMERS, and a fifth member would be a duty
// this registry does not have: it holds STREAMS ONLY (control.go's header), so there is
// no command counter here to add.
//   - SendCommand is step (5) of the command route and the only route from a recorded
//     command to a Target that is reading. It is what a human's answer rides in on too:
//     cmd/lever's decisionRelayAdapter forwards web.DecisionRelayer to it.
//   - Open and controlRelease are the stream handler's pair, and they are here because
//     the handler is in this package while the registry it registers on is built in
//     another one. controlRelease KEEPS ITS UNEXPORTED SPELLING on purpose: an exported
//     release whose argument is an unexported handle type would be a method nobody
//     outside can call, and keeping it unexported is what stops a reader from inventing
//     a second way to deregister.
//   - Live is the count the shutdown log line reports.
type ControlStreams interface {
	// SendCommand hands one recorded command to the open stream for targetID, and
	// reports whether a stream was open at all. Its implementation's own doc on
	// *controlStreamRegistry is the contract: the bool is a STATE and not an error,
	// and the two false answers — no stream (the 202) and every matching stream full
	// (the 502) — come from ONE scan under ONE lock, so a release landing between
	// them cannot relabel a wedged Target as an offline one.
	SendCommand(ctx context.Context, targetID string, command store.CommandRow) (bool, error)
	// SendFrame hands one typed ControlFrame to the open stream for targetID, and
	// reports whether a stream was open at all. It is the generalised form of
	// SendCommand: the frame's event name is validated against the closed five-event
	// set before the queue is touched, so a sixth name is refused here rather than
	// written to a Client that cannot parse it.
	SendFrame(ctx context.Context, targetID string, frame ControlFrame) (bool, error)
	// Open records that one stream started for targetID and returns its handle and the
	// count INCLUDING it.
	//
	// THE HANDLE IS AN OPAQUE TOKEN, and both halves of that are load-bearing. It is the
	// registry's own *controlStream — the type carrying the channel a command rides in on
	// — and it stays UNEXPORTED, so a caller outside this package can hold one, hand it
	// back to controlRelease, and never read what is in it. It exists only to be handed
	// back: nothing may construct one, and a nil handle (the answer a nil registry gives)
	// is a token whose release does nothing.
	//
	// IT IS SIGNED WITH THE CONCRETE TYPE AND NOT WITH A NAME FOR IT, which is a fact
	// about Go rather than a preference: an interface method's signature is matched
	// EXACTLY and a method set admits no aliasing, so a `type streamHandle =
	// controlStream` declaration here would read nicer and would not compile — the
	// concrete registry's Open returns *controlStream, and a DEFINED type would be worse
	// than useless, because a defined type's method set does not inherit its base's and
	// the registry would implement none of this face.
	Open(targetID string) (*controlStream, int64)
	// controlRelease records that one stream ended. Unexported because its argument is: a
	// caller outside this package cannot name the handle type, so it cannot call this, and
	// no handle can be released except one Open handed out.
	controlRelease(handle *controlStream)
	// Live is how many streams this process is holding right now.
	Live() int64
}

// NewControlStreams builds the open-stream registry the composition root assigns to
// ControlDeps.Streams.
//
// IT IS EXPORTED FOR ONE REASON AND THAT REASON IS WIRING: the registry has to be built
// where both its consumers are nameable — the stream handler that opens on it and the
// shutdown line that counts it live in this package, the assignment lives in cmd/lever —
// and a set a composition root cannot build is a set it leaves nil, which is a stream
// route answering 503 beside a shutdown count that reads zero for a process holding
// sessions. ControlDeps.Streams' doc records both readings of that gap.
//
// THERE IS ONE REGISTRY PER PROCESS AND THE CONSTRUCTOR DOES NOT ARRANGE THAT: it returns
// one value and the caller assigns it ONCE. buildControlDeps in cmd/lever does exactly
// that, and the reason it matters is the one the field's doc argues — a handler that built
// its own second registry would report a count of streams nobody could reach and deliver
// to a registry nobody counted.
//
// A NIL VALUE IS A LEGAL STATE AND IT MEANS "NO REGISTRY IS WIRED", and it is not a panic
// waiting to happen: every method on *controlStreamRegistry tolerates a nil receiver, so a
// nil ControlStreams answers Live() as 0 and SendCommand as "no stream was open" — the
// 202 the command route already owes a Target that is not reading — while the stream
// handler refuses outright, because a surface that cannot count what it holds cannot
// report that a drain expired.
func NewControlStreams() ControlStreams { return &controlStreamRegistry{} }

// Compile-time pin: the registry really is the face the field is typed by, so a signature
// change on *controlStreamRegistry fails HERE rather than at the one assignment site in
// cmd/lever — the pattern ControlDeps.Store's own doc asks for ("a rename in store is a
// compile error here rather than a runtime surprise").
var _ ControlStreams = (*controlStreamRegistry)(nil)

// Stream is one OPENED STREAM, as a caller outside this package may see it: the handle
// Open returns, narrowed to the one thing such a caller can honestly do with it.
//
// IT EXISTS SO THE DELIVERY IS OBSERVABLE FROM OUTSIDE, and the reason that matters is
// that the handle's own type is unexported — a test in cmd/lever can hold one and cannot
// read one, so "did the command arrive" would have no observable at all from there. This
// is the read end of the channel control.go's SendCommand writes to, which is exactly the
// read internal/server's own stream handler performs, so what a caller sees through it is
// what a Target sees on the wire.
//
// WHAT IT DELIBERATELY DOES NOT OFFER IS THE WRITE. A frame is read, never injected: the
// only way into a stream is SendCommand, which is the only route the ledger's row takes
// and the only one that cannot be used to put a payload on the wire that the vocabulary
// does not carry.
type Stream interface {
	// Out is the channel the stream's framed events are read from. It is buffered, it is
	// never closed by the registry (controlRelease only removes the handle), and reading
	// it is the caller's to bound. Each value is a ControlFrame — the event name and the
	// data payload together — which is exactly what the stream handler's writeSSE writes.
	Out() <-chan ControlFrame
}

// Out returns the channel this stream's frames are read from.
func (s *controlStream) Out() <-chan ControlFrame { return s.out }

// The registry's handles really are the narrowed face above, so a rename of the channel
// field fails here rather than at a reader.
var _ Stream = (*controlStream)(nil)
