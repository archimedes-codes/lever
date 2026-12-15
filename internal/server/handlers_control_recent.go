// Package server — GET /v1/control/commands/recent: the audit read, and the file that
// handlers_control_commands.go was split to hold it.
//
// WHY THIS IS A FILE AND NOT THE BOTTOM OF THE OTHER ONE. The two routes share a subject
// — the control-command ledger — and they shared a file until that file crossed
// AGENTS.md's 600-line tripwire. The rule says a file that crosses it "gets split, not
// appended to", and it also says a split is for a seam rather than for a number. There IS
// one here, and it is not the line count:
//
//   - THE DISPATCH IS A SIX-STEP MACHINE and this is not. handleControlCommand owns the
//     order (bound, authorise, lease, rate, RECORD, send, stamp) and every return in it is
//     a distinct fact a Controller must be able to tell apart. handleControlRecentCommands
//     has one collaborator call and no ordering to argue with.
//   - THE DISPATCH MUTATES THE LEDGER and this reads it. The never-store rule is the
//     reason the two shapes differ at all: one writes a key, the other is only allowed to
//     return metadata, and the file header of handlers_control_commands.go argues the
//     write side of that rule end to end.
//   - THE DISPATCH HOLDS A SLOT in controlOutstandingCommands and this holds nothing, so
//     the process-wide counter, its release-on-every-path defer and the -race pin beside
//     it are dispatch's business alone.
//   - THE WIRE TYPES STAY IN THE OWNER FILE. controlCommandResponse is the dispatch's
//     answer AND this route's row, so it is declared once and stays where the six steps
//     are; what moves is the envelope that only this route answers with.
//
// WHAT STAYS BEHIND: the verb set, the request and response types the two routes share,
// the message block, the outstanding bound and the ownership helper. A reader looking for any
// of those does not need to know this file exists. The shared decode plumbing is in
// handlers_control_request.go — the seam this file's sibling split drew — so the ?limit=
// policy is split across the two: controlRecentCommandsLimit's ceiling is here and
// controlLimitFromQuery's three rules are there.
package server

import (
	"errors"
	"net/http"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/store"
)

// controlRecentCommandsResponse is the body of GET /v1/control/commands/recent.
//
// controlCommandResponse is the row type it carries, and it is declared in
// handlers_control_commands.go: the dispatch answers the same shape for one command.
type controlRecentCommandsResponse struct {
	// Commands is the caller's ledger, newest first, METADATA ONLY.
	Commands []controlCommandResponse `json:"commands"`
	// Limit is the bound this response was built under, echoed so a client that
	// asked for nothing knows what the default was and one that asked for too much
	// can see the clamp rather than infer it.
	Limit int `json:"limit"`
}

// handleControlRecentCommands answers GET /v1/control/commands/recent with the
// caller's ledger, newest first, and METADATA ONLY.
//
// METADATA ONLY IS THE NEVER-STORE RULE READ FROM THE READ SIDE rather than a
// trimming: the ledger has no column that could hold a prompt, a tool argument or
// command output, so there is nothing to redact and nothing to leak. A future card
// that wants the outcome DETAIL adds it to the vocabulary of result_code, not to a
// payload column.
//
// THE OWNER COMES FROM THE CONTEXT, so this route is self-scoped by construction and
// the ledger's own user_id predicate is the second bound rather than the first.
func (s *Server) handleControlRecentCommands(w http.ResponseWriter, r *http.Request) {
	if !s.deps.Control.controlReady() {
		respondError(w, http.StatusServiceUnavailable, controlUnavailableMessage)
		return
	}

	device, ok := auth.DeviceFrom(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, controlUnauthenticatedMessage)
		return
	}
	if device.UserID == "" {
		respondError(w, http.StatusForbidden, controlUnownedMessage)
		return
	}

	limit, ok := controlRecentCommandsLimit(r)
	if !ok {
		respondError(w, http.StatusBadRequest, controlBadLimitMessage)
		return
	}

	rows, err := s.deps.Control.Store.RecentCommandsForUser(r.Context(), device.UserID, limit)
	if err != nil {
		if errors.Is(err, store.ErrDisabled) {
			respondError(w, http.StatusServiceUnavailable, controlUnavailableMessage)
			return
		}
		s.logger.Error(controlCommandLogMsg, "error", errLogControlFailed(err), "user_id", device.UserID)
		respondError(w, http.StatusInternalServerError, controlLedgerFailedMessage)
		return
	}

	respondJSON(w, http.StatusOK, controlRecentCommandsResponse{
		Commands: controlCommandResponsesFor(rows),
		Limit:    limit,
	})
}

// controlRecentCommandsLimit reads the ?limit= query parameter, through the same
// controlLimitFromQuery controlTargetsLimit calls, with its own ceiling.
//
// THE THREE RULES ARE controlLimitFromQuery'S and this function is the ceiling plus the
// shape this route answers in. What is left here is the only part that is this route's:
// the clamp DOWN to controlRecentCommandsMax, which is 500 and not the targets route's
// 1000. An earlier version of this doc said the three rules were "the same" as
// controlTargetsLimit's, which read as two independent copies of them agreeing; there is
// one copy, and both routes call it.
func controlRecentCommandsLimit(r *http.Request) (int, bool) {
	parsed, ok := controlLimitFromQuery(r)
	if !ok {
		return 0, false
	}
	if parsed > controlRecentCommandsMax {
		// Clamped DOWN, not refused, on controlTargetsLimit's stated ground.
		return controlRecentCommandsMax, true
	}
	return parsed, true
}

// controlCommandResponsesFor renders ledger rows as the metadata-only wire shape both
// control routes answer with.
//
// IT EXISTS SO THE FIELD LIST IS WRITTEN ONCE. The dispatch answers one row and the audit
// read answers many, and the two must not disagree about which columns exist — a row
// that gained a field on one route and not the other is a wire divergence no test would
// notice, because each route's test asserts its own shape.
//
// THE EMPTY SLICE IS EMPTY AND NOT nil, which is what makes a ledger with no rows answer
// `"commands":[]` rather than `"commands":null`.
//
// THE RESULT CODE IS RENDERED FROM A POINTER, and this is where the row's nil becomes
// the wire's "": CommandRow.ResultCode is a *string because result_code is a NULLable
// column and pgx refuses a NULL into a plain string (see store_control.go), while
// controlCommandResponse.ResultCode is a string on purpose — the audit wire has always
// spelled "not known yet" as the empty string, `"result_code":""` is the shape
// TestControlCommandResponseReportsWhatIsKnown pins, and a null there would be a second
// spelling of one fact for a client to reconcile. So the pointer stops here: nil means
// unknown and renders as "", exactly as the coalesced projection's empty string does.
func controlCommandResponsesFor(rows []store.CommandRow) []controlCommandResponse {
	out := make([]controlCommandResponse, 0, len(rows))
	for _, row := range rows {
		out = append(out, controlCommandResponse{
			CommandID:   row.CommandID,
			Verb:        row.Verb,
			AcceptedAt:  row.AcceptedAt,
			DeliveredAt: row.DeliveredAt,
			ResultCode:  controlResultCodeFor(row),
		})
	}
	return out
}

// controlResultCodeFor is the ONE place a ledger row's nullable result code becomes
// the wire's string, and it is a helper rather than two inline dereferences because
// the dispatch and the audit read must not disagree about what nil means.
func controlResultCodeFor(row store.CommandRow) string {
	if row.ResultCode == nil {
		return ""
	}
	return *row.ResultCode
}

// controlCommandResponseFor renders ONE ledger row as the same shape, and it is the
// dispatch's own call — the single-row form of controlCommandResponsesFor.
func controlCommandResponseFor(row store.CommandRow) controlCommandResponse {
	return controlCommandResponse{
		CommandID:   row.CommandID,
		Verb:        row.Verb,
		AcceptedAt:  row.AcceptedAt,
		DeliveredAt: row.DeliveredAt,
		ResultCode:  controlResultCodeFor(row),
	}
}

// controlRecentCommandsDefault is how many ledger rows the audit route returns when the
// query names none, and controlRecentCommandsMax the most one request may ask for. Both
// are constants on controlRecentTargetsMax's stated ground.
//
// THE DEFAULT IS controlDefaultLimit AND NOT A SECOND 100, which is the one thing the
// two ?limit= routes agree on: a default is not a policy anyone argues about the way a
// ceiling is, and two literals that happen to be equal drift the first time one moves.
// The CEILING IS THIS ROUTE'S OWN and stays 500 against the targets route's 1000,
// because the two bound different things — ledger rows against leases in memory.
//
// controlRecentCommandsLimit reads both: absent takes the default, over the cap takes
// the cap, and anything else is the caller's to fix.
const (
	controlRecentCommandsDefault = controlDefaultLimit
	controlRecentCommandsMax     = 500
)
