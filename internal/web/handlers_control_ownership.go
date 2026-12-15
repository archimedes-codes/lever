// Package web — the ownership seam the decision route answers with: does this
// device belong to the human who is answering?
//
// WHY THIS IS A FILE OF ITS OWN, on device_lister.go's and presence_reader.go's
// stated ground: one subject per file, named for its subject. The subject is ONE
// QUESTION — "may this human answer for that device" — and it has a seam to
// declare, a mount on WebsiteConfig, a message per arm and one gate the route
// calls. handlers_control_decisions.go holds the ROUTE; it does not hold the
// predicate.
//
// WHY THE ROUTE NEEDED IT, stated once because the shape of the hole is the reason
// the file exists. Every other control route is self-scoped by construction or
// gated in SQL: the pages take their human from the session, and
// POST /devices/revoke hands the store a (human.ID, device_id) pair whose
// ownership predicate lives in the statement. POST /control/decisions took a
// `target_id` from the BODY and relayed it, and the relay writes to ANY stream
// whose target id matches — DecisionRelayer carries no owner field to scope with
// and it must not grow one, because the relay's subject is delivery and the
// ownership rule is somebody else's. So the check sits here, on the side that
// knows both the caller and the rule, and it runs BEFORE anything is relayed.
//
// THE SEAM IS DECLARED HERE AND ADAPTED IN cmd/lever, for the reason
// device_lister.go states at length: internal/web imports internal/config and
// internal/oidc only, so it cannot name internal/store to run the query, and
// cmd/lever stays the only package that names both sides.
//
// THE THREE ANSWERS, AND THE ONE THAT IS DELIBERATELY MISSING. A miss is 404 with
// the "no such device" message, because "not yours" and "does not exist" have to
// stay ONE answer — internal/server's controlNotYoursMessage states the rule and
// the enumeration defence it stands for, from the device side of the same
// boundary. A 403 is NOT available here and would be the wrong fix: it asserts the
// resource exists and hands the caller a device id to go looking for again. A
// failed READ is 500 with a message of its own and must not fall into the miss
// arm, because a database blip answered as "not yours" tells a human their own
// device is not theirs. A nil collaborator is 503 and the answer is never relayed.
package web

import (
	"context"
	"net/http"
)

// The ownership route's client-visible messages. Every one is a fixed literal and
// NEVER a wrapped error's text, for the reason handlers_control_decisions.go's
// message block gives: a wrapped error can carry SQL, a file path or a connection
// string, and this response goes to a browser.
const (
	// controlNotYoursMessage answers a device that is not the caller's AND a device
	// that does not exist, and the two are ONE answer on purpose.
	//
	// IT IS A 404 AND NOT A 403, AND THAT IS THE WHOLE OF THE DEFENCE. internal/server's
	// controlNotYoursMessage states the rule and the enumeration defence beside it,
	// and revokeDeviceHandler states it from the website's own side: telling the two
	// apart would let a caller probe which device ids are paired, which is a leak
	// about other households.
	//
	// THE WORDING IS THE DEVICES PAGE'S AND NOT THE DEVICE ROUTE'S. internal/server's
	// sentence reads "no such target for this device", where "device" means the
	// Controller holding the token. Here the caller is a HUMAN and the row is a
	// device the human owns, so that wording would be false on this side of the
	// boundary; "your devices" is the phrase the devices page renders, which is what
	// makes the two answers one story for a human rather than two vocabularies.
	controlNotYoursMessage = "no such device: it is not one of your devices"
	// controlOwnershipFailedMessage answers a failed ownership READ, and it is NOT
	// controlNotYoursMessage's. A driver failure is a fact about lever rather than
	// about the device, and answering a blip as "not yours" would make a claim about
	// the human's own account that lever has no evidence for. The error is logged and
	// never rendered.
	controlOwnershipFailedMessage = "lever could not confirm that device is yours"
	// controlOwnershipUnavailableMessage answers a nil ControlOwnership, and it is a
	// SEPARATE constant from the other 503 messages in this package for the same
	// reason each of the others is separate: they name different collaborators —
	// lever cannot relay your answer, lever cannot confirm the device, lever cannot
	// read your devices, lever cannot read your settings — and one shared string
	// would be four facts wearing one sentence.
	//
	// THE DISTINCTION IS TESTED RATHER THAN ASSERTED. This route now has THREE 503s
	// across its two layers — the CSRF middleware's, a nil relay's and this one — and
	// a status-only check cannot tell them apart, so the tests in
	// handlers_control_decisions_test.go match messages and
	// TestTheThree503sOnTheDecisionRouteAreDistinguishableByMessageAndNotByStatus
	// proves the bodies differ.
	controlOwnershipUnavailableMessage = "control decisions are unavailable: lever cannot confirm the device is yours"
)

// ControlOwnership reports whether a device belongs to a human. Declared here, in
// the package that consumes it, for the reason device_lister.go states.
//
// WHY IT IS NOT A FIELD ON DecisionRelayer. The relay's subject is delivery — write
// a value to a Target's open stream — and a relayer that also answered "may this
// human answer" would be two collaborators in one seam, one of which needs a
// database and the other needs the stream registry. They are separate collaborators
// at the composition root too, and the split is what lets the route refuse BEFORE
// anything is relayed instead of discovering the mismatch on the way out.
//
// WHY THE ARGUMENTS ARE TWO STRINGS RATHER THAN A HUMAN AND A DEVICE. internal/web
// owns Human and Device, but the question is answered in SQL — `WHERE user_id = $1
// AND id = $2`, the shape revokeOwnedDeviceSQL already carries — and two bound
// parameters is the smallest thing the composition root can bind. It is the same
// reduction DeviceLister.RevokeOwnedDevice already is.
//
// A MISS IS (false, nil) AND NOT AN ERROR, per DeviceLister.RevokeOwnedDevice's
// "zero rows affected is the same answer as 'not yours'": the adapter reports
// pgx.ErrNoRows as false, so a device that is not the caller's and a device that
// was never minted are ONE value on this side of the seam. An ERROR is a THIRD
// fact — the read itself failed — and the handler answers it 500 rather than
// folding it into the 404.
type ControlOwnership interface {
	// OwnsDevice reports whether deviceID belongs to userID.
	//
	// A revoked device is NOT owned. That is the adapter's SQL rather than this
	// package's rule to enforce, and it is the clause
	// DeviceLister.RevokeOwnedDevice's statement already carries: "not yours", "not
	// found" and "revoked" are one answer, which is what keeps the 404 the handler
	// answers with from being a probe for device ids that were minted and later
	// revoked.
	OwnsDevice(ctx context.Context, userID, deviceID string) (bool, error)
}

// controlOwnershipCheck is the handler-side gate, and it returns WHAT TO WRITE
// rather than an error for the caller to map.
//
// ZERO IS THE SUCCESS ANSWER: status 0 means "proceed", and the caller reads it as
// such. It is a function on WebsiteConfig rather than a method on the seam because
// the three facts it separates are about the CONFIGURATION (is a collaborator
// wired) and the READ (did it work), neither of which is a property of a device.
//
// THE ORDER OF THE BRANCHES IS THE ORDER OF THE FACTS. A nil seam is 503 — this
// deployment cannot ask, so it must not relay an answer it could not have checked.
// A failed read is 500 — lever could not ask. A false is 404, and it is the same
// 404 a device that does not exist would get.
//
// THE HUMAN IS PASSED WHOLE AND NOT AS AN ID, and the reason is that the log line
// below reads human.ID: a gate that took a bare string would have to be handed the
// id twice, once for the query and once for the record, and the two could drift.
func (cfg WebsiteConfig) controlOwnershipCheck(r *http.Request, human Human, deviceID string) (int, string) {
	if cfg.ControlOwnership == nil {
		return http.StatusServiceUnavailable, controlOwnershipUnavailableMessage
	}
	owns, err := cfg.ControlOwnership.OwnsDevice(r.Context(), human.ID, deviceID)
	if err != nil {
		// THE ERROR IS LOGGED AND NEVER RENDERED, and the log line carries the
		// human's id — identity — and the error's TYPE rather than its text, in
		// errLogControlDecisionFailed's terms. A read failure can name a table and
		// a column, and this route's audit rule is identity and nothing else.
		cfg.LoggerOr(defaultLogger).Error("web: control ownership check failed",
			"error", errLogControlDecisionFailed(err),
			"user_id", human.ID,
		)
		return http.StatusInternalServerError, controlOwnershipFailedMessage
	}
	if !owns {
		return http.StatusNotFound, controlNotYoursMessage
	}
	return 0, ""
}
