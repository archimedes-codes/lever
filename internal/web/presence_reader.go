// Package web — the two seams the remote-control human surface consumes: the
// presence read behind the devices page's Reachable column, and the relay that
// carries a human's answer to a permission prompt to its Target.
//
// Both are declared here, in the package that consumes them, and both return a
// type this package owns — the pattern device_lister.go states at length: "so
// internal/web does NOT import internal/auth for the lister, and cmd/lever
// stays the only package that names both." These two are sharper cases than that
// one, for two reasons a reader should be told rather than left to infer.
//
// ONE: internal/presence's Lease CANNOT be imported even in principle. ARCHITECTURE.md
// gives internal/web internal/config and internal/oidc only, and the lease type is
// shaped by the registry's concurrency concerns — it is keyed by DeviceID alone so a
// re-paired device cannot inherit a previous owner's lease, it carries a UserID COPY
// for scoping a read, and every method takes `now` as an argument so eviction is a
// pure function rather than a clock read. None of that is a website's business, and
// a page that rendered presence.Lease would be rendering the registry's invariants
// as if they were columns of a view. Presence is the same reduction
// store.DeviceRow -> web.Device already is: same ideas, DIFFERENT TYPE, so the
// mapping is an ADAPTER and the adapter belongs in cmd/lever.
//
// TWO: internal/web must not name internal/server either, so the relay cannot take
// the command ROW that internal/server's registry writes to the stream. It cannot
// take the wire DECISION type either, for the same reason and the same rule. What
// it takes instead are two ids, the decision as a plain string spelled byte for
// byte the way internal/server/control_wire.go spells it, and — the one argument
// this seam adds — the HUMAN who answered, which no device-token route ever has.
// That argument is the price of the seam and it is not incidental: the human id is
// how the relay fills CommandEnvelope.ControllerID, and a parameter list that could
// not carry it could only have it invented at the adapter, which is the one place
// in the chain nobody would read.
package web

import (
	"context"
	"time"
)

// PresenceReader reports which of a human's Devices hold a live presence lease.
//
// Declared here rather than imported: internal/web may not name
// internal/presence, and the view type must not be shaped by the registry's
// concurrency concerns.
//
// IT TAKES NO `now` ARGUMENT, AND THAT IS A DELIBERATE DIVERGENCE from
// presence.Registry, whose every method takes one so a test can drive a value
// instead of sleeping. The registry answers "is this lease live as of now" because
// it OWNS the eviction decision; this seam answers "what is live right now" for a
// page render, and the page has no second clock to consult. The adapter in
// cmd/lever supplies time.Now() and is the only place that fact is decided.
type PresenceReader interface {
	// LiveForUser returns the leases owned by userID, newest first.
	//
	// Newest first by EXPIRY, which is the lease's own ordering rather than a
	// tie-break the adapter invents: a human reading the column wants the device
	// that is reachable longest from now at the top, and a lease is "a claim about
	// the future, not a record of the past" (presence.Lease.ExpiresAt).
	LiveForUser(ctx context.Context, userID string) ([]Presence, error)
}

// Presence is a lease as the website sees it. It is NOT presence.Lease.
//
// FOUR FIELDS AND NO USER ID, and the missing field is the point of the type: the
// owner was an argument to LiveForUser, so a view that carried it back would be a
// second, denormalised copy of a scoping fact the caller already supplied.
type Presence struct {
	// DeviceID is the devices.id primary key, and it is the value the devices
	// page matches a row against — the lease and the device row are two reads and
	// this is the join.
	DeviceID string
	// Name is the device name, copied at beat time by the registry rather than
	// looked up: this package has no store of its own, so whatever the page
	// renders has to ride in on the lease.
	Name string
	// ExpiresAt is when this lease stops being evidence. It is a claim about the
	// FUTURE and never a timestamp of the past, which is the distinction the
	// devices page's Reachable column is headed to keep: a lease that has expired
	// is not a stale reading of the device, it is the absence of any reading.
	ExpiresAt time.Time
	// Will is what the Target declared its disappearance means, applied on expiry
	// rather than inferred. It is carried as TEXT and rendered as text: lever never
	// has to guess what a sudden absence meant, so the page does not have to
	// either.
	Will string
}

// Reachable reports whether this presence is evidence AT ALL rather than a
// reading of it.
//
// It is UNEXPORTED and nothing else in the package branches on it, and the reason it
// exists anyway is that its doc is where the rule is written: templates/devices.html
// guards on the nil SLICE — which is what keeps render_test.go's TestEveryTemplateParses
// green over a zero pageData, because an unguarded {{range}} or a function call over a
// field no handler filled is exactly the panic that test catches — and a template
// cannot ask whether an expiry has passed. This can, so a future edit that renders
// ExpiresAt without asking the question gets the answer from one place rather than
// inventing a second comparison.
//
// It takes the clock rather than reading time.Now() because internal/presence
// states the reason for that shape and this file adopts it: a pure function of
// (value, now) is a thing a test can drive, and "the difference between a test
// that proves eviction and one that sleeps."
func (p Presence) Reachable(now time.Time) bool {
	return p.ExpiresAt.After(now)
}

// DecisionRelayer carries one human's answer to a permission prompt to the Target
// that asked.
//
// THIS IS THE ONLY SEAM IN LEVER THAT ACCEPTS A REMOTE ANSWER, and the placement is
// the whole of R3 rather than an implementation detail. A device token proves a
// machine, not a person: auth.Device is {ID, Name, Scope, UserID} and carries
// nothing about who is holding it, so no value of a device scope makes a machine
// into somebody who could answer. internal/server therefore refuses
// POST /v1/control/decisions with 403 (handlers_control_decisions_denied.go), and
// the route that ACCEPTS is this package's POST /control/decisions behind
// RequireHumanSession — a different path on a different router, one rename away
// from the refusal, which is why handlers_control_decisions.go carries the
// silent-shadow warning from this side.
//
// NO DEPENDENCIES ARE TOUCHED. cmd/lever adapts this onto internal/server's
// *controlStreamRegistry.SendCommand, which is the one shipped method that writes
// to a Target's open stream; the registry itself is unexported and internal/web may
// not name internal/server in any case.
type DecisionRelayer interface {
	// RelayDecision delivers the human's answer to the prompt the Target
	// identified by targetID is waiting on, and reports whether a stream was open.
	//
	// THE THREE ARGUMENTS AND THE ONE THE SEAM ADDS, so the mapping onto
	// SendCommand is not left to be guessed:
	//
	//   - targetID is the device the prompt belongs to, which is
	//     store.CommandRow.TargetID.
	//   - requestID is the client-issued key the Target put on the prompt, which
	//     is store.CommandRow.CommandID. It is a KEY and not a lookup: the relay
	//     does not verify that the prompt exists, and it must not have to — the
	//     at-most-once design makes an unrecognised key a no-op rather than an
	//     error, and a seam that claimed otherwise would be promising lever a
	//     prompt store it does not have.
	//   - decision is one of the two members of control_wire.go's closed enum,
	//     spelled "allow" or "reject". It is a plain string HERE because
	//     internal/web may not name internal/server's Decision type, and the
	//     adapter is where it becomes one. handlers_control_decisions.go's
	//     controlDecision type is the same vocabulary on this side of the seam.
	//   - humanID is the user who answered, and it is the ONLY field on this seam
	//     that no device-token route could supply. The relay uses it for
	//     store.CommandRow.UserID and ControllerID — the two that name a person
	//     rather than a machine — so it is passed in rather than looked up: a
	//     lookup at the adapter would be a second read of a fact the handler
	//     already has on the request context, and an invented one would be a
	//     guess about who answered.
	//
	// THE BOOL IS A STATE AND NOT AN ERROR, exactly as SendCommand's is and for
	// exactly the reason it gives: false means the Target has no open stream, so
	// the answer was taken and nothing will deliver it, and under R2 that is a DENY
	// rather than a pending promise. An ERROR is a different fact — a stream was
	// there and the write could not be made — and the two must never be collapsed,
	// because collapsing them either tells the human their answer was lost when it
	// was merely queued, or tells them a wedged Target was simply offline.
	RelayDecision(ctx context.Context, targetID, requestID, decision, humanID string) (delivered bool, err error)
}
