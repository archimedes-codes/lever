// The decision relay: the one collaborator internal/web declares for the answer a
// human gives to a permission prompt, and the adapter that carries it to the Target's
// open stream.
//
// WHY THIS IS A FILE OF ITS OWN, on web_devices.go's and presence.go's stated ground:
// one subject per file at the composition root, named for the subject. web.go holds the
// website's adapters and builders and crossed AGENTS.md's 600-line tripwire once already,
// so the relay — the ONE seam in lever that accepts a remote answer — gets its own file
// rather than an append to it, and its pins go in the same block the plan points at.
//
// WHAT MEETS HERE. internal/web declares web.DecisionRelayer and consumes it from
// POST /control/decisions; internal/server owns the registry that writes to a Target's
// stream. Neither may name the other (ARCHITECTURE.md: the website imports config and
// oidc only, and server does not import web), so cmd/lever is the only package that can
// hold both halves and translate between them. That makes this adapter the whole of
// R3's data path: a human's answer, a device's stream, and nothing in between that lever
// does not spell out.

package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/archimedes-codes/lever/internal/server"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/web"
)

// decisionRelayAdapter is the open-stream registry seen as web.DecisionRelayer.
//
// IT IS ONE REGISTRY SEEN THROUGH TWO SEAMS, and that is the reason it is an adapter at
// all rather than a call: web.DecisionRelayer is declared in internal/web, which may not
// import internal/server, and internal/server's registry is what writes to a stream. The
// translation between the two spellings is a composition-root fact, so it lives here and
// nowhere else — the same rule that put deviceListAdapter, presenceRegistryAdapter and
// userStoreAdapter in this package.
//
// WHAT IT DOES NOT DO IS RECORD. The device-side command route records a key before it
// dispatches (handleControlCommand step (4)), and this adapter does not: web's doc fixes
// requestID as a KEY and not a lookup ("the relay does not verify that the prompt
// exists"), the ledger has no column that could hold the answer, and a second recording
// path for the same key would be a second policy for one fact. So the answer is
// RELAYED and the fact that it arrived is recorded where the answer is audit-worthy —
// internal/web's audit line, which carries the human and the device id and nothing of
// the decision.
type decisionRelayAdapter struct {
	// streams is the SAME server.ControlStreams value Deps.Control.Streams holds, and
	// it is an interface rather than a concrete type for the reason minterAdapter's is
	// spelled out on ControlStreams: server.NewControlStreams is the sole constructor,
	// the composition root assigns it once, and a second registry would report a count
	// nobody could reach.
	streams server.ControlStreams
}

// RelayDecision hands the human's answer to the Target that asked, and reports whether
// a stream was open to receive it.
//
// THE FOUR ARGUMENTS LAND WHERE web.DecisionRelayer's doc says they land:
//
//   - targetID is store.CommandRow.TargetID, the device the prompt belongs to.
//   - requestID is store.CommandRow.CommandID — the key the Target put on the prompt,
//     echoed on the stream as CommandEnvelope.ID so the Target can match the answer to
//     the prompt it is waiting on. Nothing here verifies that the key exists, which is
//     the seam's stated contract rather than a gap: at-most-once makes an unrecognised
//     key a no-op rather than an error.
//   - decision becomes a server.Decision, and it is VALIDATED HERE rather than trusted,
//     because web.Decision's own closed enum is the only thing standing between a
//     request body and this value and the two packages cannot share the type. The
//     spellings match byte for byte ("allow", "reject"), and a value outside the pair is
//     an error rather than a coercion: answering a prompt on the human's behalf is not
//     something this path is here to do, and R2's deny-on-drop rule covers a connection
//     that ENDED, not an answer that was malformed.
//   - humanID becomes BOTH UserID and ControllerID. It is the only field on the seam no
//     device-token route could supply, and it is used for both because the row it feeds
//     is a CommandRow: UserID is the owning human the audit list reads, and
//     ControllerID names the principal that issued the command — here a person rather
//     than a device, which is exactly what R3 says about this route.
//
// THE TWO ANSWERS ARE NOT COLLAPSIBLE, and the adapter is where the distinction has to
// survive: false means the Target has no open stream, so the answer was taken and
// nothing will deliver it and internal/web answers 409 with "answer again"; an error
// means a stream was there and the write could not be made, which is 502. Collapsing
// them would either tell a human their answer was lost when it was merely queued, or
// tell them a wedged Target was simply offline.
//
// THE ROW IS BUILT HERE AND NOT READ, because there is no prompt store to read from:
// CommandID, TargetID, UserID and ControllerID are the four the frame carries, and the
// verb is the one member of the closed set this path may use. The three timestamps the
// ledger would have stamped are absent from the frame, so a handler that relayed through
// this path writes no claim about them.
func (a decisionRelayAdapter) RelayDecision(ctx context.Context, targetID, requestID, decision,
	humanID string) (bool, error) {
	if a.streams == nil {
		// Unwired, and it is a fact about the wiring rather than about the Target: the
		// handler's own nil check answers 503 before this is reached, so the arm is a
		// guard for a caller that built the adapter without a registry. Saying so beats
		// answering "no stream", which would be a claim about the Target.
		return false, errors.New("lever: relay decision: no control stream registry is wired")
	}
	answer := server.Decision(decision)
	if !answer.DecisionValid() {
		return false, fmt.Errorf("lever: relay decision: %q is not one of the two answers", decision)
	}

	row := store.CommandRow{
		CommandID:    requestID,
		UserID:       humanID,
		TargetID:     targetID,
		ControllerID: humanID,
		Verb:         server.CommandVerbDecision,
	}

	delivered, err := a.streams.SendCommand(ctx, targetID, row)
	if err != nil {
		// Wrapped with %w so a caller can branch on the cause, and the error TEXT is
		// the adapter's business alone: internal/web logs the error's TYPE and nothing
		// of it (errLogControlDecisionFailed), which is the rule this line must not
		// undo by having nothing to redact.
		return false, fmt.Errorf("lever: relay decision to target: %w", err)
	}
	return delivered, nil
}

// Compile-time pin: the adapter really is the seam internal/web declares. A rename or a
// signature change on either side fails HERE, at the composition root, rather than
// silently at a seam — and TestDecisionRelayAdapterIsNotStructural in web_test.go is the
// assertion that this one is not satisfied by accident the way deviceListAdapter's is.
var _ web.DecisionRelayer = decisionRelayAdapter{}
