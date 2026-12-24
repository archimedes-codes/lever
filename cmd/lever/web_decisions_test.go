// The decision and ownership adapter tests: the seams decisionRelayAdapter and
// deviceOwnershipAdapter in web_decisions.go make, and the source assertions that
// stand in for a database this suite does not have.

package main

import (
	"context"
	"reflect"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/server"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/web"
)

// TestDecisionRelayAdapterIsNotStructural is the same complaint as the device lister's
// one, pointed at the seam that carries a HUMAN'S ANSWER: web.DecisionRelayer is
// declared in internal/web, and the only thing in the tree that can write to a Target's
// open stream is internal/server's registry, which no package outside it may name. So
// there is no candidate type to satisfy the interface by accident — which is exactly why
// the assertion is worth having: it says the ADAPTER is load-bearing today, and it fails
// on a rename on either side rather than at a seam.
//
// THE TWO HALVES, and they are not redundant. The first says the registry does NOT satisfy
// the website's relay (it cannot: the argument lists differ, and internal/web cannot name
// server at all), so decisionRelayAdapter is not a reflex. The second says the adapter
// DOES satisfy it, which is the half that reddens when web.DecisionRelayer or
// server.ControlStreams moves.
//
// IT BELONGS WITH TestDeviceListAdapterIsNotStructural in web_devices_test.go FOR THE
// REASON presence_test.go's TestPresenceRegistryAdapterIsNotStructural does: the
// assertion that a seam is not satisfied by accident belongs with the other assertions
// about seams, not scattered through the adapters' own test files.
func TestDecisionRelayAdapterIsNotStructural(t *testing.T) {
	// The registry is the value the adapter forwards to, and it is the one candidate an
	// outside package could have hoped to hand straight to the website.
	var candidate any = server.NewControlStreams()
	if _, ok := candidate.(web.DecisionRelayer); ok {
		t.Error("server.ControlStreams satisfies web.DecisionRelayer structurally: the relay " +
			"adapter is now redundant and should be deleted rather than kept")
	}

	var adapter any = decisionRelayAdapter{}
	if _, ok := adapter.(web.DecisionRelayer); !ok {
		t.Error("decisionRelayAdapter stopped satisfying web.DecisionRelayer: either side's " +
			"signature moved, and the compile-time pin in web_decisions.go should have caught " +
			"it first")
	}

	// THE ARGUMENT LIST IS PINNED TOO, because the mapping is the substance of this
	// adapter and a rename that keeps the shape would satisfy both assertions above while
	// changing what reaches the Target. Six in, and the order is part of the claim: a
	// context, then targetID, requestID, decision and humanID — the last of which is the
	// one no device-token route could supply.
	method, ok := reflect.TypeOf(decisionRelayAdapter{}).MethodByName("RelayDecision")
	if !ok {
		t.Fatal("decisionRelayAdapter has no RelayDecision method")
	}
	in := method.Type
	if got := in.NumIn(); got != 6 {
		t.Fatalf("RelayDecision takes %d arguments, want 6 (the context and the seam's four "+
			"strings): the argument list moved and the mapping onto SendCommand has to be "+
			"re-derived", got)
	}
	// The first argument is a context.Context, and it is compared as a TYPE rather than
	// by kind: a context is an interface, so a Kind check would pass for any interface at
	// all and would not be the claim being made.
	if got := in.In(1); got != reflect.TypeOf((*context.Context)(nil)).Elem() {
		t.Errorf("RelayDecision's first argument is %s, want a context.Context: the seam's first "+
			"argument moved", got)
	}
	for i := 2; i < 6; i++ {
		if kind := in.In(i).Kind(); kind != reflect.String {
			t.Errorf("RelayDecision's argument %d is %s, want a string: the seam's four strings "+
				"are ids and one vocabulary member", i-1, kind)
		}
	}
	if outs := method.Type.NumOut(); outs != 2 {
		t.Errorf("RelayDecision returns %d values, want 2: the bool is a STATE and not an error, "+
			"and collapsing the two is the failure this seam exists to prevent", outs)
	}
}

// TestDecisionRelayAdapterForwardsTheFourArgumentsWhereTheSeamSays: the mapping is the
// whole of the adapter, so it is asserted rather than documented — targetID and
// requestID become the row's TargetID and CommandID, the decision becomes a
// server.Decision and is REFUSED outside the closed pair, and humanID becomes BOTH
// UserID and ControllerID because those are the two fields that name a person.
//
// THE REGISTRY IS THE REAL ONE, and the delivery is observed through it rather than
// through a fake: Open is the only way to put a stream in it, and Live is the count the
// shutdown line reads, so a relay that wrote nowhere would show up as a false bool rather
// than as a missing call.
func TestDecisionRelayAdapterForwardsTheFourArgumentsWhereTheSeamSays(t *testing.T) {
	streams := server.NewControlStreams()
	relay := decisionRelayAdapter{streams: streams}

	// No stream is open, so the honest answer is false and no error: the Target is not
	// listening, which is the state internal/web answers 409 for.
	delivered, err := relay.RelayDecision(context.Background(), "target-1", "request-1",
		"allow", "human-1")
	if err != nil {
		t.Fatalf("RelayDecision with no open stream: %v", err)
	}
	if delivered {
		t.Error("RelayDecision reported a delivery with no stream open, so a human would be told " +
			"their answer arrived when nothing received it")
	}

	// THE CLOSED ENUM IS ENFORCED HERE AND NOT TRUSTED, because web.Decision's own check
	// lives in a package the adapter cannot share a type with. A third value is an error
	// rather than a coercion: answering a prompt on the human's behalf is not something
	// this path is here to do.
	if _, err := relay.RelayDecision(context.Background(), "target-1", "request-1", "maybe", "human-1"); err == nil {
		t.Error("RelayDecision accepted a decision outside the closed pair: lever would be " +
			"answering a prompt the human did not answer")
	}

	// WITH A STREAM OPEN, the answer rides through.
	//
	// IT IS READ OFF THE STREAM'S OWN CHANNEL AND NOT THROUGH AN EXPORTED RELEASE, and
	// the shape is the point rather than a workaround: ControlStreams keeps controlRelease
	// unexported on purpose, because an exported release whose argument is an unexported
	// handle type would be a method nobody outside this package can call. So the way a
	// caller OUTSIDE internal/server observes a delivery is exactly the way a Target does
	// — the frame arrives on the stream — and that is the same observation the command
	// route's own delivery test makes one package over.
	handle, opened := streams.Open("target-1")
	if opened != 1 {
		t.Fatalf("Open returned a count of %d, want 1", opened)
	}

	delivered, err = relay.RelayDecision(context.Background(), "target-1", "request-1", "reject", "human-1")
	if err != nil {
		t.Fatalf("RelayDecision with an open stream: %v", err)
	}
	if !delivered {
		t.Error("RelayDecision reported no delivery with a stream open, so the command route and " +
			"the relay would disagree about the same registry")
	}

	// THE FRAME IS THE ANSWER'S ROUTE, and it carries the three ids CommandEnvelope
	// declares: the request id as the envelope's ID (so the Target can match it to the
	// prompt it is waiting on), the Target it was addressed to, and the human who
	// answered as the ControllerID — which is R3 read off the wire rather than argued in
	// a comment.
	//
	// THE ANSWER'S OWN VALUE IS ON THE WIRE NOW, and that is the fix this card
	// makes. CommandEnvelope carries a Decision field — one of the two validated
	// members {allow, reject}, omitted when empty — so the Target can match the
	// answer to the prompt it is waiting on. It is validated at the relay before
	// the row is built, so a value outside the closed pair never reaches the wire.
	// The ledger keeps metadata only: the answer is not persisted, it rides the
	// stream and lives in internal/web's own audit line.
	select {
	case frame := <-handle.Out():
		if frame.Event != server.EventCommand {
			t.Errorf("the frame's event is %q, want %q: the queue carries a typed "+
				"ControlFrame, and the event name travels with the data", frame.Event, server.EventCommand)
		}
		for _, want := range []string{"request-1", "target-1", "human-1"} {
			if !strings.Contains(frame.Data, want) {
				t.Errorf("the frame the relay wrote does not carry %q, so the four arguments did "+
					"not land where web.DecisionRelayer says they land: %s", want, frame.Data)
			}
		}
		if !strings.Contains(frame.Data, server.CommandVerbDecision) {
			t.Errorf("the frame carries no %q verb, so the Target cannot tell an answer from a "+
				"command: %s", server.CommandVerbDecision, frame.Data)
		}
		// THE ANSWER ITSELF IS ON THE WIRE, and that is the fix this card makes:
		// CommandEnvelope.Decision carries the validated allow/reject answer so the
		// Target can match it to the prompt it is waiting on. It is omitted when
		// empty, so a non-answer command carries exactly the fields it always did.
		if !strings.Contains(frame.Data, `"decision":"reject"`) {
			t.Errorf("the frame's data does not carry the decision answer %q: the relay must "+
				"put the validated answer on the wire as CommandEnvelope.Decision, not just "+
				"the verb: %s", `"decision":"reject"`, frame.Data)
		}
	default:
		t.Error("the relay reported a delivery and wrote no frame to the open stream")
	}

	// The count is the number the shutdown line reports, and it is 1 here because the
	// stream this test opened is still open: the relay does not close it, and a relay that
	// did would be closing a session it does not own.
	if got := streams.Live(); got != 1 {
		t.Errorf("Live() = %d after the relay, want 1: the relay touched the registry's count "+
			"rather than only writing to the stream", got)
	}

	// THE UNWIRED ADAPTER SAYS SO RATHER THAN ANSWERING "no stream", which would be a
	// claim about the Target rather than about the wiring.
	if _, err := (decisionRelayAdapter{}).RelayDecision(context.Background(), "t", "r", "allow", "h"); err == nil {
		t.Error("an adapter with no registry answered as though the Target had no stream")
	}
}

// TestDeviceOwnershipAdapterReusesTheOwnerFirstStatementShape is the pin that stands
// in for an internal/store test, on the ground presence.go's controlAuthorizerAdapter
// names for its own copy: this package owns no SQL statement the store guards, so the
// statement's SHAPE is what the source assertions have to hold.
//
// WHAT IS PINNED, and each item is the property rather than the spelling:
//
//   - the statement reads from devices and binds `user_id` as $1 and `id` as $2, so
//     the OWNER predicate leads. That is the owner-scoping rule as a statement
//     property: an adapter that filtered in Go would answer yes for any device id it
//     was handed.
//   - `revoked_at IS NULL` is present, so "not yours", "never existed" and "revoked"
//     are ONE answer rather than a probe for ids that were minted and later revoked.
//   - the pool guard is present, because Pool() hands back the pool and a nil one
//     would panic in a request goroutine — the failure mode internal/web has no
//     answer for.
//   - a miss is (false, nil) and NOT an error, so the handler's 404 stays
//     indistinguishable between "not yours" and "does not exist".
//
// IT IS A SOURCE ASSERTION and honest about being one: there is no database in this
// suite, so the claim is about the source a reviewer reads. It is the same idiom
// presence_test.go's TestControlAuthorizerReadsAreOwnerScopedBelow uses.
func TestDeviceOwnershipAdapterReusesTheOwnerFirstStatementShape(t *testing.T) {
	src := productionSource(t, "web_decisions.go")

	if !strings.HasPrefix(controlDeviceOwnershipSQL, "SELECT true FROM devices") {
		t.Errorf("the ownership statement does not read from devices: %q", controlDeviceOwnershipSQL)
	}
	ownerIdx := strings.Index(controlDeviceOwnershipSQL, "user_id = $1")
	idIdx := strings.Index(controlDeviceOwnershipSQL, "id = $2")
	switch {
	case ownerIdx < 0 || idIdx < 0:
		t.Errorf("the ownership statement does not bind user_id as $1 and id as $2: %q", controlDeviceOwnershipSQL)
	case ownerIdx > idIdx:
		t.Errorf("the id predicate precedes the owner predicate, so the binding order a reader sees "+
			"is the reverse of the scoping rule: %q", controlDeviceOwnershipSQL)
	}
	if !strings.Contains(controlDeviceOwnershipSQL, "revoked_at IS NULL") {
		t.Errorf("the ownership statement does not refuse a revoked device, so the website's 404 "+
			"would confirm a revoked device id exists: %q", controlDeviceOwnershipSQL)
	}

	body, ok := funcBodyOf(src, "func (a deviceOwnershipAdapter) OwnsDevice(")
	if !ok {
		t.Fatal("web_decisions.go has no OwnsDevice method on deviceOwnershipAdapter")
	}
	if !strings.Contains(body, "a.pg.Pool() == nil") {
		t.Errorf("OwnsDevice does not guard a nil pool, so a poolless *store.PG panics instead of "+
			"answering \"no\":\n%s", body)
	}
	for _, want := range []string{"pgx.ErrNoRows", "store.ErrDisabled"} {
		if !strings.Contains(body, want) {
			t.Errorf("OwnsDevice does not treat %s as a (false, nil) miss, so a miss reaches the "+
				"handler as an error and the 404 becomes a 500:\n%s", want, body)
		}
	}
	if !strings.Contains(body, "%w") {
		t.Errorf("OwnsDevice does not wrap the driver failure, so the cause is lost:\n%s", body)
	}
}

// TestDeviceOwnershipAdapterIsNotStructural is this file's standing complaint about
// the website's seams, pointed at the new one: nothing else in the tree proved
// web.ControlOwnership was not satisfied by accident, and a rename on either side
// would fail at a SEAM rather than at the composition root.
//
// BOTH HALVES. The first says *store.PG does NOT satisfy the seam today, so the
// adapter is load-bearing rather than a reflex — and if that ever flips, the adapter
// is redundant and should be deleted rather than kept. The second says the ADAPTER
// does satisfy it, which is the half that fails on a rename.
func TestDeviceOwnershipAdapterIsNotStructural(t *testing.T) {
	var candidate any = store.PG{}
	if _, ok := candidate.(web.ControlOwnership); ok {
		t.Error("*store.PG satisfies web.ControlOwnership structurally: the adapter is now redundant " +
			"and should be deleted rather than kept")
	}
	var adapter any = deviceOwnershipAdapter{}
	if _, ok := adapter.(web.ControlOwnership); !ok {
		t.Error("deviceOwnershipAdapter stopped satisfying web.ControlOwnership: either side's " +
			"signature moved, and the compile-time pin beside decisionRelayAdapter's should have " +
			"caught it first")
	}
}
