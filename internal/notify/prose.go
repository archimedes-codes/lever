package notify

// THE TWO FIXED SUBJECT/BODY PAIRS, as their own file and not an appendix to
// channelconfig.go, for the reason AGENTS.md gives for splitting rather than as a
// preference: channelconfig.go crossed its 600-line tripwire in the same commit that
// the review's D3 finding demanded the literals be PINNED, and a file about to cross is
// split in the same commit that grows it, "while the reason for it is still obvious".
//
// THE SEAM IS THE SUBJECT: channelconfig.go holds the CHANNEL SET (which channels are
// configured, in what order, and the credential check that omits an unconfigured one)
// and this file holds the MESSAGE CONTENT (what lever says, per kind). They were never
// one subject — the pairing is historical — and the split changes nothing a caller
// sees: both files are package-private and Prose's signature is unchanged.

// The two notification kinds' prose, as TWO FIXED-LITERAL PAIRS.
//
// THESE ARE THE ONLY USER-FACING NOTIFICATION PROSE IN THE TREE, and they MOVED
// HERE from internal/server/handlers_notifications.go on the card that landed the
// fan-out. The reason for the move is stated in that file's own comment, which is
// the authority for it: "THE COMPOSITION HAPPENS HERE AND IN ONE PLACE, … so the
// two routes cannot drift into different wording for the same kind" — and the
// queued delivery path cannot reach an unexported function in another package.
// Moving them is the only option that keeps ONE copy, and there is one: grep for
// either subject line returns this file and this file alone.
//
// WHAT DID NOT CHANGE AND MUST NOT BE READ AS HAVING CHANGED: no fmt, no
// text/template and no interpolation anywhere, before the move or after it. A
// per-channel template would be the FIRST text/template import in the tree, and
// CONTEXT.md's property ③ ("the prose is lever's") is the property that keeps a
// device's words out of lever's identity. The move changed HANDS, not CONTENT.
const (
	// notifyQuestionSubject and notifyQuestionBody answer KindQuestion: a session
	// is blocked waiting for a human answer.
	notifyQuestionSubject = "Archimedes: a session needs your answer"
	notifyQuestionBody    = "A session is waiting for an answer before it can continue. " +
		"Open Archimedes to respond."
	// notifyFinishedSubject and notifyFinishedBody answer KindFinished: the session
	// completed its work.
	notifyFinishedSubject = "Archimedes: a session finished"
	notifyFinishedBody    = "A session finished its work. Open Archimedes to see the result."
)

// Prose is lever's fixed subject/body pair for a kind, and it is THIS package's
// implementation of QueueProse.
//
// IT IS AN EMPTY STRUCT RATHER THAN A CONFIGURED ONE, because there is nothing to
// configure: two pairs, chosen by kind, no interpolation. A configured one would be
// a template with an extra step.
//
// THE PROSE IS STILL LEVER'S, AND MOVING PACKAGES DID NOT CHANGE THAT. It was two
// fixed literals in internal/server selected by a switch over a validated
// vocabulary, and it is the same two fixed literals in the same switch.
// CONTEXT.md's property ③ survives untouched, and the move must not be read as
// "the prose changed" — it changed HANDS, not CONTENT.
type Prose struct{}

// Prose returns the subject and body for one validated kind.
//
// IT IS A SWITCH OVER A VALIDATED VOCABULARY AND NOT A COMPOSITION: two literals
// in, two literals out, no fmt and no template anywhere. That is the whole
// anti-spoofing argument for the message CONTENT — a device chooses WHICH pair it
// gets and nothing more.
//
// THE DEFAULT ARM IS UNREACHABLE ON THE SYNCHRONOUS PATH, because
// internal/server's notificationKind has already refused anything Kind.Valid does
// not accept. It is NOT dead here: the queue hands this method whatever Kind a row
// carries, and DrainOne's invalid-kind arm parks such a row before it ever gets
// this far, so the arm exists for a caller that skipped that check. It answers the
// QUESTION pair rather than an empty one so that an impossible case cannot become
// a Message Validate refuses — which would turn a routing bug into a 500 on one
// path and into a row parked for "validate" on the other.
func (Prose) Prose(kind Kind) (subject, body string) {
	switch kind {
	case KindFinished:
		return notifyFinishedSubject, notifyFinishedBody
	case KindQuestion:
		return notifyQuestionSubject, notifyQuestionBody
	default:
		return notifyQuestionSubject, notifyQuestionBody
	}
}
