// Package server — the capability seams a control session reaches through, and the struct
// Deps holds them in.
//
// WHY A FILE OF ITS OWN, on notifications_seams.go's stated ground: a seam is
// declared WHERE IT IS CONSUMED rather than in the package's collaborator pile
// (ARCHITECTURE.md's dependency rule), so the reader of the control handlers finds
// the interfaces and the handlers that reach through them in one pass — and
// server.go holds the FIELD, not the type.
//
// THE THIRD IMPORT, AND IT IS PERMITTED. internal/presence appears here and
// therefore in internal/server, which is the reverse edge of the one ADR 0012
// cares about: `presence` is a stdlib-only leaf, the dependency rule is one-way,
// and internal/server already imports other leaves (internal/store, internal/auth,
// internal/ratelimit). That is why presence must NEVER import anything of ours —
// the edge only stays acyclic while the other side stays empty.
package server

import (
	"context"
	"time"

	"github.com/archimedes-codes/lever/internal/presence"
	"github.com/archimedes-codes/lever/internal/store"
)

// ControlAuthorizer answers the two questions a control session must re-ask
// repeatedly rather than once: does this Controller own the Target it is driving,
// and is the Target still live?
type ControlAuthorizer interface {
	// OwnsTarget reports whether targetID belongs to userID. "Not yours" and
	// "not found" are the SAME answer, per the owner-scoping rule.
	OwnsTarget(ctx context.Context, userID, targetID string) (bool, error)
	// RecheckTarget is the revocation re-check on a held stream: a fresh read
	// of the device row, by id. It never sees the token, because auth.Device
	// deliberately carries none.
	RecheckTarget(ctx context.Context, userID, targetID string) (bool, error)
}

// ControlStore is the keyed command ledger: the three methods
// internal/store/store_control.go puts on *PG and nowhere else.
//
// IT IS AN INTERFACE SO THE SEAM COSTS NO ADAPTER, and *store.PG satisfies it
// STRUCTURALLY — the three signatures below are the three method signatures
// spelled out exactly, so a rename in store is a compile error here rather than a
// runtime surprise. That is the property store_control.go's header claims for
// itself ("internal/server declares its ControlStore seam itself in
// internal/server/control_seams.go (Task 3), with the three signatures below
// spelled out there, and *PG satisfies it STRUCTURALLY").
//
// IT IS NOT ON THE FOUR-METHOD store.Store INTERFACE, and that is the whole
// reason the no-database boot still works: store.Disabled has no stub for any of
// the three, so a deployment with no Postgres answers 503 from the nil
// Deps.Control rather than from an ErrDisabled return someone had to remember to
// write.
type ControlStore interface {
	// RecordCommand inserts the key before the relay dispatches, so a crash
	// between the two leaves a recorded-but-undelivered key rather than a
	// silently re-runnable one. A duplicate key with identical content is a retry
	// and returns the ORIGINAL row; a duplicate whose content differs is
	// store.ErrCommandConflict.
	RecordCommand(ctx context.Context, in store.CommandIn) (store.CommandRow, error)
	// MarkCommandDelivered stamps delivered_at on one row the caller owns, and
	// its not-found sentinel is the one answer for "no such key", "not yours" and
	// "already delivered".
	MarkCommandDelivered(ctx context.Context, userID, commandID string, at time.Time) error
	// RecentCommandsForUser returns the audit rows for one user, newest first,
	// capped at limit. An empty slice is a real answer and not an error.
	RecentCommandsForUser(ctx context.Context, userID string, limit int) ([]store.CommandRow, error)
}

// defaultControlRecheckInterval is how long a held stream waits before re-reading
// its Target's row when ControlDeps.RecheckInterval is zero.
//
// THIRTY SECONDS IS ADR 0012's NUMBER, and it is the same 30 s as the Target's
// presence beat — a coincidence of shape rather than a rule: one bounds how long a
// lease survives a silent Target, the other how long a revoked credential keeps a
// stream open. The worst case the interval buys is stated in that record and not
// hidden: a revoked Target keeps a held stream open for up to one re-check
// interval after RevokeDevice commits.
const defaultControlRecheckInterval = 30 * time.Second

// defaultControlPresenceTTL is how long a Target's presence lease lives once it
// stops beating, for the case ControlDeps.PresenceTTL is zero.
//
// IT IS THE SAME 45s AS LEVER_PRESENCE_TTL's DEFAULT, and the two are one number
// reached from two directions rather than a coincidence to be reconciled:
// internal/config's load() refuses a zero value for that key, so an operator's
// environment always arrives here with a positive one, and this constant is the
// answer for the hand-built ControlDeps a test or a caller can still hold. The
// derivation is MQTT's -- 1.5x the 30 s beat, so one missed beat survives and the
// second still evicts -- and README's LEVER_PRESENCE_TTL row is the user-facing
// copy of that arithmetic.
//
// THE PAIR MOVES TOGETHER, and that is the fact this constant has to carry because
// it is one of the two numbers a change has to touch. A TTL equal to the beat is a
// lease the first lost beat evicts, which a Controller reads as a Target that keeps
// dropping off and coming back rather than as one missed beat. There is deliberately
// NO variable for the 30 s beat: lever only ever sees the TTL, and the beat is a
// client-side contract (card #48).
const defaultControlPresenceTTL = 45 * time.Second

// ControlDeps is the remote-control collaborator set. It is a struct rather than
// four Deps fields because the control routes are one subject and a partially
// wired control surface is not a state worth representing: Deps.Control == nil is
// the whole "absent" answer.
type ControlDeps struct {
	// Auth authorises and re-authorises a control session.
	Auth ControlAuthorizer
	// Store is the keyed command ledger.
	Store ControlStore
	// Presence is the lease registry, and it is the INTERFACE (presence.Registry),
	// never *presence.Memory — a concrete type here would leak New()'s return
	// type into Deps.
	Presence presence.Registry
	// RecheckInterval is how often a held stream re-reads its Target's row.
	// Zero means 30 s. It is a field rather than a package constant so this task
	// can test a value and Task 7 can fill it from config without editing this
	// file.
	RecheckInterval time.Duration
	// PresenceTTL is how long a Target's lease lives once it stops beating, which
	// is the window presence.Registry.Beat is handed on every beat and the window
	// `GET /v1/control/targets` keeps listing a quiet device for. Zero means 45 s.
	//
	// IT IS A FIELD AND NOT A PACKAGE CONSTANT IN THE HANDLER, and the shape is
	// RecheckInterval's exactly: internal/presence takes the TTL as a Beat
	// ARGUMENT rather than reading internal/config, because the package is a leaf
	// and imports nothing of ours -- so the VALUE has to be carried in, and the
	// place to carry it is the collaborator set cmd/lever fills from config. Filling
	// it from cfg.PresenceTTL is what makes LEVER_PRESENCE_TTL a live key; before
	// this field existed the key was parsed, validated, rendered in the startup line
	// and read by nothing, so an operator who set 5m got a 45 s lease and a boot log
	// that said 5m.
	//
	// IT IS NOT A LEASE THE CONTROLLER DICTATES. The value is read from the process's
	// own configuration and never from a request body: controlBeatRequest declares no
	// ttl, so a Target cannot lengthen its own lease by claiming to be more alive
	// than it is.
	PresenceTTL time.Duration
	// Streams is the open-STREAM registry (control.go), and it carries BOTH duties
	// the control surface has on streams: the count Task 7 logs when a drain
	// expires, and the only route from a recorded command to a Target that is
	// reading its stream (SendCommand).
	//
	// IT IS ONE FIELD AND NOT TWO, and the decision is recorded here because the
	// two sibling cards that produced this seam disagreed and a future reader must
	// not have to re-derive it. Task 3 named the field `Streams` and justified a
	// fourth field on the registry being unreachable from Task 7's shutdown log
	// line; Task 4 then wrote handlers that read a SECOND, differently-named field
	// `Sender` for the same underlying thing. They are the same registry:
	//
	//   - A `Streams` with no `Sender` COMPILES and silently 202s every command.
	//     That is precisely the state this struct's own doc refuses to represent —
	//     "a partially wired control surface is not a state worth representing" —
	//     and two fields is how it becomes representable.
	//   - The wiring mistake would be silent in the worst direction: 202 is a
	//     success status, so a half-wired process would answer as though it had
	//     delivered, and the Controller would learn nothing until a Target reported
	//     that no command had arrived.
	//   - Both duties are already in one place. control.go holds the count AND the
	//     per-stream write channel, and the handler that opens the stream is the
	//     handler that registers it.
	//
	// THE FIELD'S TYPE IS AN EXPORTED INTERFACE, ControlStreams (control.go), and the
	// change from a concrete *controlStreamRegistry is the seam this card closed. The
	// cost the concrete type carried was stated here: it is unexported, so cmd/lever
	// could not NAME the type and the one line that fills the field was unreachable
	// from the package that owns wiring — which left the stream route answering 503
	// (the handler refuses a nil registry) while the shutdown log line reported
	// open_control_streams=0 for a process that was holding sessions. NewControlStreams
	// is the constructor that makes the field fillable, and the interface keeps the
	// registry's internals private on the way out.
	//
	// IT IS A FIELD RATHER THAN SOMETHING THE HANDLER CONSTRUCTS, on Task 3's
	// stated ground: there is exactly one registry per process, so the count is the
	// count and the delivery target is the same registry the count came from. A NIL
	// FIELD MEANS NO REGISTRY IS WIRED, and the two consumers answer it differently on
	// purpose — the stream handler refuses with 503 because a surface that cannot count
	// what it holds cannot report that a drain expired, while the command route proceeds
	// and 202s, because "no stream was open" is the honest answer there.
	Streams ControlStreams
	// Rate bounds how many commands ONE Controller may dispatch, and it is step (3)
	// of the six-step order in handlers_control_commands.go.
	//
	// A NIL Rate MEANS NO BOUND IS APPLIED, and that is decided here rather than
	// left to the handler: the handler's guard is `if rate := …Rate; rate != nil`,
	// so a nil field skips step (3) entirely and the request proceeds to the
	// record. That is Deps.Limiter's stated rule turned around — "a budget nobody
	// configured must not invent one" — and it is the reading LEVER_CONTROL_COMMAND_
	// BURST=0 wants too, because internal/ratelimit's own New() answers "disabled"
	// for a zero burst: a deployment that sets zero gets an ALLOWING limiter, and
	// a deployment that wires nothing gets no limiter. Both are "no bound", and
	// neither is a refusal.
	//
	// THE METHOD SET IS ratelimit.Limiter's Allow AND ALONE, so the value Task 7
	// wires is a ratelimit.Limiter with no adapter, on the NotifierAddress
	// precedent. See controlCommandRateLimiter for why Sweep is not in it.
	Rate controlCommandRateLimiter
	// CommandWindow is the refill period of the control command rate limiter, from
	// LEVER_CONTROL_COMMAND_WINDOW (default one minute). It is the AttemptBudget
	// .Interval half of the budget: Burst (LEVER_CONTROL_COMMAND_BURST) is how many
	// commands one Controller may dispatch at once, and CommandWindow is the minimum
	// gap between refills once that burst is spent. Zero means the default one
	// minute, resolved here for a hand-built ControlDeps rather than in config.
	//
	// IT IS A FIELD AND NOT A PACKAGE CONSTANT IN THE HANDLER, on PresenceTTL's
	// stated ground: internal/ratelimit takes the budget as a config.AttemptBudget
	// and cmd/lever's buildControlDeps composes it from cfg.ControlCommandBurst and
	// cfg.ControlCommandWindow. A hand-built set that carries a zero gets the
	// default, which is what keeps a test that wires a real limiter honest.
	CommandWindow time.Duration
}

// defaultControlCommandWindow is the refill period of the control command rate
// limiter when ControlDeps.CommandWindow is zero.
//
// ONE MINUTE IS THE DEFAULT, and it is the pair to ControlCommandBurst's default
// of ten: ten commands at once, then one per minute once the burst is spent. It
// is a rate bound on a Controller that is dispatching commands, not an abuse
// control on an unauthenticated client — the claim budget's 2m and the login
// budget's 1m are the neighboring shapes. The value lives here rather than in
// internal/config's defaults literal only because a hand-built ControlDeps can
// carry a zero; config.Load always supplies a positive value.
const defaultControlCommandWindow = time.Minute

// controlCommandWindow returns the refill period this struct asks for, with the
// zero case resolved.
//
// THE METHOD IS ON THE STRUCT AND FOR THE REASON controlRecheckInterval's gives:
// a zero CommandWindow is one fact ("nobody configured one") and every reader
// should get the same answer without re-deriving the fallback.
func (c ControlDeps) controlCommandWindow() time.Duration {
	if c.CommandWindow <= 0 {
		return defaultControlCommandWindow
	}
	return c.CommandWindow
}

// controlRecheckInterval returns the interval this struct asks for, with the zero
// case resolved.
//
// THE METHOD IS ON THE STRUCT AND NOT A PACKAGE FUNCTION BECAUSE THE DEFAULT
// BELONGS TO THE VALUE: a zero RecheckInterval is one fact ("nobody configured
// one") and every reader of it should get the same answer without each
// re-deriving the fallback.
//
// A NEGATIVE INTERVAL IS RESOLVED TO THE SAME DEFAULT, and the reason is not
// tidiness: time.NewTicker PANICS on a non-positive interval, and a panic in a
// request goroutine is the one failure mode this package has no answer for. The
// trade is stated rather than hidden — a misconfigured negative interval becomes a
// 30 s re-check rather than an error — because the alternative is a process that
// dies on the first stream it is asked to hold, and TestControlDepsZeroMeansThirtySeconds
// pins the behaviour rather than leaving it to be discovered.
func (c ControlDeps) controlRecheckInterval() time.Duration {
	if c.RecheckInterval <= 0 {
		return defaultControlRecheckInterval
	}
	return c.RecheckInterval
}

// controlPresenceTTL returns the lease TTL this struct asks for, with the zero case
// resolved.
//
// THE METHOD IS ON THE STRUCT AND FOR THE REASON controlRecheckInterval's gives: a
// zero PresenceTTL is one fact ("nobody configured one") and every reader should get
// the same answer without re-deriving the fallback.
//
// A NON-POSITIVE TTL IS RESOLVED TO THE SAME DEFAULT AS A ZERO ONE, and the reason is
// the same as the re-check interval's rather than tidiness. config's load() refuses
// both for LEVER_PRESENCE_TTL, so the only way to arrive here with one is a
// hand-built ControlDeps; a zero would be a lease that has already expired -- an
// empty presence list with a Target connected -- and a negative one the same fact
// written more strangely. Resolving both to 45 s keeps a misconfigured value from
// failing open, which is the direction this feature cannot afford.
//
// THE BEAT IS NOT RE-DERIVED FROM IT. presence.Registry.Beat computes ExpiresAt from
// the TTL it is handed, so the value read here is the whole of the number: the beat
// interval itself has no variable and no constant, on controlBeatRequest's stated
// ground.
func (c ControlDeps) controlPresenceTTL() time.Duration {
	if c.PresenceTTL <= 0 {
		return defaultControlPresenceTTL
	}
	return c.PresenceTTL
}

// controlReady reports whether this collaborator set is wired enough to serve a
// control session: the three collaborators that must be present.
//
// ALL THREE AND NOT ONE, because a partially wired control surface is not a state
// worth representing — that is the reason ControlDeps is a struct rather than three
// Deps fields, and this method is where the reason becomes a check. A nil Auth
// cannot authorise, a nil Presence cannot answer "is the Target live", and a nil
// Store cannot record what was asked; a stream that opened on any one of those
// would be a session lever cannot vouch for.
//
// STREAMS IS NOT CHECKED HERE AND THAT IS THE ONE ASYMMETRY WORTH NAMING. The
// registry is checked SEPARATELY, by the consumer that needs it: the stream handler
// answers 503 for a nil registry, because a surface that cannot count what it is
// holding cannot report that a drain expired, which ADR 0012's measurement makes
// the only observable signal that one did. The asymmetry is now a consequence of the
// two consumers rather than of the field's type — the command route needs no such
// check because SendCommand on a nil registry answers "no stream was open". The command handler needs no such check:
// SendCommand on a nil registry answers "no stream was open", which is the 202 the
// route already owes a Target that is not reading.
//
// RATE IS NOT CHECKED EITHER, and its zero is a DEPLOYMENT STATE rather than a
// wiring bug: a nil Rate means no bound is applied, which is what
// LEVER_CONTROL_COMMAND_BURST=0 means too. Refusing a request for want of a
// budget nobody configured would invent the bound this package is not owed.
//
// THE RECHECK INTERVAL IS NOT CHECKED, and the reason is that a zero there IS a
// deployment state — nobody set LEVER_CONTROL_RECHECK_INTERVAL — rather than a
// wiring bug, so controlRecheckInterval resolves it to 30 s instead of refusing it.
//
// THE PRESENCE TTL IS NOT CHECKED EITHER, for the same reason and by the same
// mechanism: a zero is "nobody set LEVER_PRESENCE_TTL" and controlPresenceTTL
// resolves it to 45 s.
func (c *ControlDeps) controlReady() bool {
	if c == nil {
		return false
	}
	return c.Auth != nil && c.Store != nil && c.Presence != nil
}
