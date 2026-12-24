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
//
// THE FILE HOLDS A SECOND SUBJECT, AND IT IS THE ROUTE'S OWNERSHIP GATE:
// deviceOwnershipAdapter, web.ControlOwnership over a *store.PG. It belongs here
// rather than in a file of its own because it is the OTHER HALF OF ONE HANDOVER — the
// route relays only after it has proven the caller owns the Target — and because its
// SQL is deliberately the same shape as controlAuthorizerAdapter's in presence.go,
// which this file may not edit. Keeping the two adapters that answer "who may act on
// this device" in ONE file is what makes the shared shape visible; splitting them by
// package would hide it.

package main

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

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
		// THE ANSWER ITSELF, carried on the row so controlCommandFrame can put it on
		// the wire as CommandEnvelope.Decision. It was validated against the closed
		// pair above, so the value that reaches the Target is one of {allow, reject}
		// and never a free-text or an option id. It is NOT persisted: the ledger
		// keeps metadata only, and the answer lives on the wire and in internal/web's
		// own audit line.
		Decision: string(answer),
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
// silently at a seam — and TestDecisionRelayAdapterIsNotStructural in web_decisions_test.go is the
// assertion that this one is not satisfied by accident the way deviceListAdapter's is.
var _ web.DecisionRelayer = decisionRelayAdapter{}

// deviceOwnershipAdapter is a *store.PG seen as web.ControlOwnership: the one
// question the decision route has to ask before it relays, "does this device belong
// to the human who is answering".
//
// WHY IT IS A SEPARATE TYPE FROM controlAuthorizerAdapter, WHICH ASKS THE SAME
// QUESTION ABOUT THE SAME ROW. The two seams are declared in different packages —
// web.ControlOwnership in internal/web, server.ControlAuthorizer in
// internal/server — and neither package may name the other, so the two questions
// cannot share a type even though they share a statement. What they DO share is the
// SQL's shape, and that is the property worth pinning rather than a type: one
// owner-first predicate, the `user_id` binding LEADING so the owner-scoping rule is
// a statement property rather than a Go check.
//
// THE STATEMENT IS A COPY AND NOT AN IMPORT, and the reason is the dependency rule
// rather than taste: controlDeviceOwnerSQL is an unexported constant in
// cmd/lever/presence.go, and a second unexported constant in this file is the price
// of two packages declaring the two seams. The copy is deliberate and the reason it
// cannot drift silently is named below, where the constant is written.
//
// IT ANSWERS "IS THIS DEVICE YOURS" AND NOT "IS IT LIVE". Reachability is the
// relay's business and the stream registry already answers it: a Target with no open
// stream gets the route's 409, which is the honest answer for a device that is
// owned and not listening. Folding the lease check in here would answer 404 for a
// device the human owns, which is a claim about their account lever has no
// evidence for.
type deviceOwnershipAdapter struct {
	// pg is the store the row is read from. A concrete *store.PG for the reason
	// minterAdapter's is: buildApp asserts the store down to *store.PG before it
	// builds a website at all, and a poolless *PG is unreachable.
	pg *store.PG
}

// controlDeviceOwnershipSQL answers "is this device owned by this human", and it is
// controlDeviceOwnerSQL's statement written beside the seam that needs it.
//
// THE SHAPE IS THE PROPERTY, NOT THE SPELLING. `user_id = $1` LEADS, because the
// owner-scoping rule is a statement property rather than a Go check: a caller that
// filtered in Go would answer yes for any device id it was handed. `AND revoked_at
// IS NULL` is here for the same clause deviceSQLCurrent, revokeOwnedDeviceSQL and
// controlDeviceOwnerSQL already carry — "not yours", "never existed" and "revoked"
// are ONE answer, and telling them apart would let a caller probe which device ids
// are paired.
//
// THE ONE DIFFERENCE FROM controlDeviceOwnerSQL IS THE PARAMETER ORDER, and it is
// the order web.ControlOwnership's arguments arrive in (userID then deviceID). The
// two parameters are the same two columns; only the binding positions differ, which
// is why the statement is written out here rather than shared as a variable.
const controlDeviceOwnershipSQL = `SELECT true FROM devices
     WHERE user_id = $1
       AND id = $2
       AND revoked_at IS NULL`

// OwnsDevice reports whether deviceID belongs to userID.
//
// A MISS IS (false, nil) AND NOT AN ERROR, per web.ControlOwnership's doc and per
// DeviceLister.RevokeOwnedDevice's stated ground: the handler answers 404 for "not
// yours" and for "never existed" alike, and an error would put the distinction on
// the wire. pgx.ErrNoRows is the miss.
//
// store.ErrDisabled IS ALSO A (false, nil), and it is the no-database deployment
// rather than a fault, on the ground sweepPairingCodes and controlAuthorizerAdapter's
// deviceIsDrivable already give.
//
// ANYTHING ELSE IS AN ERROR AND IS WRAPPED WITH %w, so a driver failure is visible
// as one rather than reported as "not yours": the handler answers 500 for that arm,
// and answering a blip as a miss would tell a human their own device is not theirs.
func (a deviceOwnershipAdapter) OwnsDevice(ctx context.Context, userID, deviceID string) (bool, error) {
	// THE POOL GUARD IS internal/store's OWN IDIOM APPLIED AT THE SEAM: Pool() hands
	// back the pool itself, so a nil one is reachable from here and a QueryRow on it
	// would panic in a request goroutine. The answer is "no", the same one a miss
	// gets, because a poolless store is the no-database deployment rather than a
	// refusal about this device.
	if a.pg == nil || a.pg.Pool() == nil {
		return false, nil
	}

	var owned bool
	err := a.pg.Pool().QueryRow(ctx, controlDeviceOwnershipSQL, userID, deviceID).Scan(&owned)
	switch {
	case err == nil:
		return owned, nil
	case errors.Is(err, pgx.ErrNoRows):
		return false, nil
	case errors.Is(err, store.ErrDisabled):
		return false, nil
	default:
		return false, fmt.Errorf("lever: read device ownership for the decision route: %w", err)
	}
}

// Compile-time pin: the adapter really is the seam internal/web declares, beside
// decisionRelayAdapter's above. A rename or a signature change on either side fails
// HERE, at the composition root, rather than silently at a seam.
var _ web.ControlOwnership = deviceOwnershipAdapter{}
