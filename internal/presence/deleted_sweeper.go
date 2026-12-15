// Package presence — what this file no longer holds, and why.
//
// It used to hold a second sweeper: (*Memory).Run, the package-level Start that
// delegated to it, sweepInterval and the maxSweepInterval cap they shared. All four are
// gone, and the reasoning is kept here because the shape of what is missing is the part
// a reader has to know.
//
// WHY THEY WERE DEAD. cmd/lever owns the presence sweeper's goroutine --
// runPresenceSweeper in cmd/lever/presence.go -- and it drives the EXPORTED
// (*Memory).Sweep at the period LEVER_PRESENCE_SWEEP_INTERVAL sets, on the rule that
// internal/server must never start a sweeper and the composition root owns every
// goroutine it starts. Run derived its own period as ttl/2 instead, which is precisely
// what made that config key dead: the value was parsed by internal/config, validated
// there, rendered by Safe() in the startup line and read by nothing, so with the 45 s
// TTL default the registry ticked at 22.5 s while the configuration said 15 s. Start
// was a one-line delegation to Run and had no production caller at all.
//
// WHAT SURVIVES AND WHAT IT IS. The sweeper this package offers is Registry.Sweep
// (memory.go): one pass, the evicted count returned, no goroutine, no logger, no
// opinion about a period. That is the whole primitive cmd/lever needs, and it is
// exported precisely so the composition root can be the thing that decides when to
// call it.
//
// WHY THE ttl/2 DERIVATION IS NOT MERELY UNCALLED BUT WRONG HERE. It couples two
// knobs that are independent by design: the lease TTL (how long evidence lasts) and
// the sweep period (how often the registry looks for expired evidence). Bounding
// steady-state memory at 1.5x the live set is a fine property for a derived period and
// a poor one for a key an operator can set, because the derivation makes the key a
// LIE -- it renders a number the registry never uses. Two independent keys with one
// read site each is the honest shape, and config's own tests pin the independence.
//
// THE RULE THIS FOLLOWS, stated because the deleted code carried four hundred lines of
// reasoning about clamps, overflow and a fail-open guard: dead code with a doc comment
// is worse than no code. Every one of those arguments -- the 2^62 cap that can never
// bind for a plain halving, the non-positive-TTL refusal that protected a derivation
// nobody called -- was sound and all of it protected nothing in production. The
// hazard the guards existed for is still handled, by the caller that actually runs:
// runPresenceSweepLoop refuses a non-positive interval by waiting on the context and
// sweeping once on the way out rather than constructing a ticker, because
// time.NewTicker panics on one.
//
// WHAT MUST NOT COME BACK. A sweeper inside this package. internal/presence is a leaf
// that imports nothing of ours and holds no logger and no clock of its own; a package
// that started its own goroutine would outlive whatever registry handle a caller held,
// which is the reason ARCHITECTURE.md gives for cmd/lever owning every sweeper. Sweep
// stays a call a caller makes, and the period stays somebody else's decision.
package presence
