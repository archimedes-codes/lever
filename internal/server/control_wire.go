// Package server — the remote-control wire vocabulary: the events a stream carries, the verbs a
// Controller may send, and the ONE closed answer a Permission prompt may receive.
//
// THE VOCABULARY IS THE LOAD-BEARING PART OF THIS CARD, and the reason it lives in
// a file of its own is that a vocabulary cannot be widened later for free. Three
// rules bind it and all three are constraints on the VOCABULARY ITSELF, so a
// vocabulary that shipped without them could not acquire them without a breaking
// change — which is why they land before the first frame does. The record of all
// three, with the citations, is docs/decisions/0012-control-session-push-channel-and-held-connection-revocation.md
// ("Four authority rules, R1–R4"); this file is the half of that record a compiler
// can check.
//
// R1 — A CONTROLLER SENDS DECISIONS, NEVER POLICY. There is no operation in this
// file that writes a rule, edits Beyond-boundary policy, changes a Trusted Space
// flag or alters an allowlist. Not "restricted" — ABSENT. The evidence is the
// policy-drift attack rather than prompt injection: a remote answer to a
// permission prompt carried a deny-rule deletion, and the deletion "leaves the
// same records as a local edit by the operator, so Claude Code cannot tell who
// wrote a rule" (arXiv:2611.32195). So the answer type below is a closed enum of
// two members and carries no option_id: the desktop grounding shows ONE
// respond_permission call performs TWO policy writes keyed on a caller-supplied
// option_id, so a vocabulary that accepted one would have handed the Controller
// the very write R1 exists to exclude. The check is control_r1_walk_test.go's, and it is a walk
// of this package's SOURCE rather than of a list a test declares: every non-test .go file in
// internal/server is parsed with go/parser and every struct the package builds is walked —
// exported or not, at every depth, recursing into named field types — and a field named
// OptionID, Policy, Rule or Allowlist fails it. That walk rather than this comment is what stops
// a later card widening the vocabulary.
//
// WHAT THE WALK DOES NOT SEE, and it is stated here because the sentence above would otherwise
// overclaim. A walk by NAME catches a field called Policy and not one called DeleteRule, and it
// resolves a named type only within this package, so a field whose type lives in another package
// is named and not descended into. The two CLOSED SETS are a separate pin
// (control_vocabulary_pins_test.go): the enum's two members and the verbs' five, each derived
// from the validator the handlers call rather than restated beside itself.
//
// R2 — A DROPPED CONNECTION IS A DENY, and it is why nothing in this file may look
// like a pending answer. ACP v2's normative MUST: "An error response is not
// approval, and neither is a connection that ends before the Client answers. The
// Agent MUST NOT treat either as approval." This is a deliberate departure from
// OpenClaw's durable-first precedent and the cost is honest: a Controller whose
// connection blinks after answering has answered NOTHING and must answer again.
// It is the reason the stream carries `revoked` rather than a promise of retry,
// and the reason the command ledger in internal/store/store_control.go is not a
// queue.
//
// R4 — AT-MOST-ONCE, KEYED, NEVER AUTO-RETRIED. Every command carries a
// client-issued id and the stream echoes it, which is what CommandEnvelope.ID is.
// ORDERING ACROSS THE TWO CONNECTIONS IS LEVER'S TO GUARANTEE: a command POST and
// the event stream are separate TCP connections and nothing decides which arrives
// first, so a Controller MUST NOT infer ordering from arrival. CommandEnvelope is
// the only event payload a Controller can receive, so it is where that rule is
// stated on the wire rather than only in a doc.
package server

// The SSE event names, one constant per `event:` line lever writes.
//
// THE SET IS CLOSED AND IT IS THE ONE IN ADR 0012. A sixth name is a protocol
// change, not an addition: a Controller that does not know a name has to guess
// whether it is an instruction, and guessing about an instruction is how a
// control channel starts doing things nobody asked it to.
const (
	// EventLease is the presence-lease notice: a Target's liveness evidence moved.
	// It carries no lease body — GET /v1/control/targets is the relist primitive
	// and is where the leases are read (ADR 0012 Decision 1: the stream is
	// additive over the relist, not a replacement for it).
	EventLease = "lease"
	// EventCommand carries one command from the Target's stream to the Target, in
	// CommandEnvelope's shape.
	EventCommand = "command"
	// EventEvent is the generic lever-side event: a state change that is neither a
	// command nor an answer. It is the one name here that is deliberately vague,
	// and it is vague because its body is a fixed id rather than a payload — the
	// never-store rule (internal/store/store_control.go's header) forbids putting
	// prompt text, tool output or raw error text on the wire.
	EventEvent = "event"
	// EventDecisionRequest asks the human for an answer to a permission prompt.
	// The REQUEST rides the stream to whoever is watching; the ANSWER never comes
	// back on it — see handleControlDecisionDenied and R3.
	EventDecisionRequest = "decision-request"
	// EventRevoked is written exactly once, immediately before the stream closes
	// because the Target was revoked or could not be re-checked. FIXED BODY, and
	// the reason is R2: a Client that cannot tell "revoked" from "the connection
	// ended" would have to guess, and a guess in the other direction — treating
	// the end of a stream as approval — is the one thing the normative rule
	// forbids.
	EventRevoked = "revoked"
)

// validControlEvents is the closed set of the five SSE event names, and it is
// the membership test SendFrame applies before a frame enters a stream's queue.
//
// IT IS A MAP RATHER THAN A SWITCH on the constants for the same reason
// validCommandVerbs is a map: the membership test is the caller-side check, and
// a sixth constant added beside the five without a map entry is refused here
// rather than silently written to a Client that cannot parse it.
var validControlEvents = map[string]bool{
	EventLease:           true,
	EventCommand:         true,
	EventEvent:           true,
	EventDecisionRequest: true,
	EventRevoked:         true,
}

// IsControlEvent reports whether name is one of the five events ADR 0012
// records.
//
// It exists so SendFrame can refuse a frame whose event name is outside the
// closed set by VALUE rather than by duplicating the list: a frame that is not
// in it is a protocol change and is refused, and a frame that is in it needs no
// membership test beyond this one lookup.
func IsControlEvent(name string) bool { return validControlEvents[name] }

// The command verbs, matching the `verb` column's vocabulary in
// 0010_control_commands.sql and the five members
// internal/store/store_control.go's CommandIn documents.
//
// A VERB IS A VOCABULARY MEMBER AND NEVER A PROMPT'S TEXT, which is the
// never-store rule read from the wire side: the ledger refuses to hold a column
// shaped like prose, so the wire refuses to send one either.
const (
	// CommandVerbPrompt asks the Target to start an interaction.
	CommandVerbPrompt = "prompt"
	// CommandVerbDecision delivers the human's answer to a prompt. The answer is
	// Decision, and it is a closed enum rather than an option id.
	CommandVerbDecision = "decision"
	// CommandVerbStart asks the Target to begin whatever "begin" means for it.
	CommandVerbStart = "start"
	// CommandVerbStop asks the Target to stop.
	CommandVerbStop = "stop"
	// CommandVerbStatus asks for state.
	CommandVerbStatus = "status"
)

// validCommandVerbs is the closed set, and it is unexported because nothing above
// this file branches on it: a verb that is not in it is refused at the handler,
// and a verb that is in it needs no membership test beyond a map lookup.
var validCommandVerbs = map[string]bool{
	CommandVerbPrompt:   true,
	CommandVerbDecision: true,
	CommandVerbStart:    true,
	CommandVerbStop:     true,
	CommandVerbStatus:   true,
}

// IsCommandVerb reports whether verb is a member of the command vocabulary.
//
// It exists so a handler can refuse an unknown verb by VALUE rather than by
// duplicating the list: the ledger's own doc says the vocabulary's enforcement is
// the CALLER's, and this is that caller-side check in one place rather than five.
func IsCommandVerb(verb string) bool { return validCommandVerbs[verb] }

// Decision is the answer to a Permission prompt, and it is a CLOSED ENUM OF TWO
// MEMBERS.
//
// THIS IS R1'S STRUCTURAL HALF, and the closedness is the whole of it. There is
// no third member, there is no option_id field, and there is no free-text reason:
// the desktop grounding shows one respond_permission call performing two policy
// writes keyed on a caller-supplied option_id, so an enum wide enough to carry one
// would be a policy write with a decision's clothes on. A wider wire is not
// additive and a narrower one is, so the enum ships at two members rather than at
// two-plus-a-reserved-third.
type Decision string

// The two members. There is no third.
const (
	// DecisionAllow permits the prompted action.
	DecisionAllow Decision = "allow"
	// DecisionReject refuses it. A reject and a dropped connection are the SAME
	// answer under R2, and neither is approval.
	DecisionReject Decision = "reject"
)

// DecisionValid reports whether d is one of the two members.
//
// It is a method rather than a package function because the decision is the
// thing being validated, and because a Controller that sends a third value must be
// refused rather than treated as a reject: rejecting an unknown answer would be
// lever answering the prompt on the human's behalf, which R2's deny-on-drop rule
// does NOT authorise — that rule covers a connection that ENDED, not an answer
// that was malformed.
func (d Decision) DecisionValid() bool {
	return d == DecisionAllow || d == DecisionReject
}

// String renders the decision for a log line. It exists so a decision is never
// logged as a bare string that a future member could turn into something a reader
// has to go and decode: auth.Device's String method is the precedent, and the
// reason is the same — a renderer is a closed set and a struct is not.
func (d Decision) String() string { return string(d) }

// CommandEnvelope is the payload of EventCommand, and its ID is R4's whole
// mechanism: the client-issued key the Target echoes, so a retry of the same
// command is recognisable rather than a second execution.
//
// THE FIELDS AND NOT A PAYLOAD, because a payload is the thing both the ledger's
// never-store rule and R1 refuse. Verb is a vocabulary member from the list
// above; TargetID and ControllerID are ids. Decision is the ONE field that is
// neither an id nor a verb: it is the validated allow/reject answer a human
// session gave to a Permission prompt, carried so the Target can match the answer
// to the prompt it is waiting on. It is OMITTED when empty, so a command that is
// not an answer carries exactly the four fields every other route's envelope
// carries. It is validated against the closed two-member enum before it is
// written — a value outside {allow, reject} is refused at the relay, not
// forwarded — and it is never persisted: the ledger keeps metadata only, so the
// answer lives on the wire and in the website's own audit line, not in a column.
type CommandEnvelope struct {
	// ID is the client-issued command id, echoed back so a Controller can match
	// the command it sees on the stream to the POST it made.
	ID string `json:"id"`
	// Verb is a member of the command vocabulary.
	Verb string `json:"verb"`
	// TargetID is the device the command is addressed to.
	TargetID string `json:"target_id"`
	// ControllerID is the device that issued it, which is the authenticated one.
	ControllerID string `json:"controller_id"`
	// Decision is the human's validated answer to a Permission prompt, one of the
	// two Decision members. Empty means the command is not an answer and the key
	// is omitted from the JSON. It is never free text and never an option id —
	// R1's closed enum is the whole of what may cross this field.
	Decision Decision `json:"decision,omitempty"`
}

// ControlFrame is one typed SSE frame on a control stream: the event name and
// the data payload, carried together from the registry to the writer.
//
// THE QUEUE HOLDS A FRAME AND NOT A STRING, and the split from the earlier
// data-only queue is the fix for the double-framing defect control.go's header
// records: a queue that held a whole `event: …\ndata: …` string and a writer that
// framed it again produced `data: event: command` inside the data line, which no
// CommandEnvelope decoder could read. One frame, one place — the registry
// builds the typed frame, the handler writes it, and writeSSE spells `event:`
// and `data:` exactly once.
//
// Event is validated against the closed five-event set by SendFrame before the
// frame enters the queue: a sixth name is a protocol change, not an addition,
// and a Controller that does not know a name has to guess whether it is an
// instruction.
type ControlFrame struct {
	// Event is one of the five Event* constants above.
	Event string
	// Data is the frame's payload — CommandEnvelope's JSON, RevokedBody's JSON,
	// or another fixed body — with no `event:` or `data:` line inside it.
	Data string
}

// DecisionEnvelope is the payload of EventDecisionRequest: the prompt a human has
// to answer, in ids only.
//
// NO PROMPT TEXT, AND THAT IS NOT A TRUNCATION. The prompt body, the tool
// arguments and the tool results belong to the session that is running them, not
// to lever's stream: ADR 0012's never-store rule states the same list for the
// ledger, and a stream that carried the prompt would be the one channel in the
// tree that could refute lever's "the server holds ciphertext" posture. A human
// reads the prompt where the session is; lever carries the fact that one is
// waiting.
type DecisionEnvelope struct {
	// CommandID is the command the prompt belongs to, so the answer a human
	// gives is keyed to something the ledger already holds.
	CommandID string `json:"command_id"`
	// TargetID is the device that asked.
	TargetID string `json:"target_id"`
}

// RevokedBody is the payload of EventRevoked, and its message is a FIXED STRING.
//
// It says nothing about WHICH check failed, because the two causes — revoked and
// uncheckable — are one answer to the stream and must stay one: naming the cause
// would tell a Controller when lever's database was down. That collapse is
// internal/auth's 503-never-a-grant rule read from the other side.
type RevokedBody struct {
	// Message is the fixed reason text.
	Message string `json:"message"`
}

// controlRevokedMessage is the one string RevokedBody ever carries, and it is a
// constant rather than a literal at the write site so the fixed body is one place
// to change and one place to test.
const controlRevokedMessage = "the control session was closed: the target was revoked or could not be re-checked"
