// Package server — the open-STREAM registry: how many streams this process is holding right now,
// and the zero-value guards that keep a missing one from panicking.
//
// WHAT IS DELIBERATELY NOT HERE. No command state, no command counter, no
// per-device map of open streams, and nothing that could hold a database
// connection: Task 4 owns the command counter in its own file, and ADR 0012's pool
// argument is the reason the second absence is not an oversight — MaxConns is 10
// (internal/store/store.go), so any structure that kept a pool slot per session
// would cap lever at ten concurrent sessions regardless of hardware. The
// notification queue's rule is the precedent this file follows: never hold a
// transaction or a pool slot across a slow operation, and here the slow operation
// is a stream that lives for hours.
//
// WHAT A COUNT IS GOOD FOR, given that the registry holds no state worth
// enumerating. Two things, both measured:
//
//   - Graceful shutdown does NOT close an open stream, so a control session's
//     bound is its own. ADR 0012 records the measurement: with a real listener and
//     a 1 s drain budget, Shutdown returned context deadline exceeded, the client's
//     connection stayed open, and the handler's context was NEVER cancelled. The
//     only observable signal that a drain expired is Shutdown's return value, and
//     that is Task 7's log line — the error plus this count.
//   - "Is this process holding streams at all" is the question an operator asks
//     when a Controller reports it cannot connect, and it is answerable without
//     holding a single thing about WHICH streams. That is the trade: a number an
//     operator can read, rather than a map that would have to be audited.
//
// THE COUNTER IS AN ATOMIC AND NOT A MUTEX-GUARDED FIELD, and the reason is the
// shutdown watcher: it reads this count while the server is already tearing itself
// down, and a mutex there is a lock acquisition in the one place that must not
// block. There is no other shared state to guard, which is why there is no mutex
// in this file at all — the type is one counter and nothing else.
package server

import "sync/atomic"

// controlStreamRegistry counts the streams this process is holding open.
//
// THE ZERO VALUE IS USABLE, and that is a deliberate property rather than an
// accident of the type: a registry nobody opened is a registry with no streams, so
// a caller that never touches it never has to ask whether it exists.
//
// IT IS A COUNT AND NOT A SET, and the absence of the set is the design: the
// registry knows HOW MANY streams are open and nothing else, so there is no
// per-stream state for a reader to go stale, and no way to leak a stream's identity
// into a log line.
type controlStreamRegistry struct {
	// opened is the number of streams currently held open. Atomic rather than
	// mutex-guarded so the shutdown watcher can read it while the server is
	// tearing down, and so the zero value is usable without an init.
	opened atomic.Int64
}

// Open records that one stream started and returns the count including it.
//
// The return value exists so a caller can log the count without a second read,
// which would race with another stream opening between the two.
func (r *controlStreamRegistry) Open() int64 {
	if r == nil {
		// A nil registry is an unwired control surface, and the handlers answer
		// 503 before they get here — so this arm is a guard against a future
		// caller rather than a reachable path. Returning 0 is the honest answer:
		// nothing is being counted.
		return 0
	}
	return r.opened.Add(1)
}

// Close records that one stream ended.
//
// IT IS NOT FLOORED, and the missing floor is deliberate: a registry that went
// negative would mean an Open whose Close never ran, which is a bug worth seeing in
// the number rather than hiding behind a clamp. Clamping would let an unbalanced
// Close look like a balanced one.
func (r *controlStreamRegistry) Close() {
	if r == nil {
		return
	}
	r.opened.Add(-1)
}

// Live is the open-stream count, the number Task 7 logs when a drain expires.
//
// A nil registry reads 0 rather than panicking, on the same ground as Open: the
// absence of the registry is a wiring fact, and a shutdown watcher that panicked
// while the process was already exiting would turn a bounded shutdown into a crash.
func (r *controlStreamRegistry) Live() int64 {
	if r == nil {
		return 0
	}
	return r.opened.Load()
}
