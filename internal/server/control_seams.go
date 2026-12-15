// Package server — the three capability seams a control session reaches through, and the struct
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

// ControlDeps is the remote-control collaborator set. It is a struct rather than
// three Deps fields because the control routes are one subject and a partially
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
	// Streams is the open-STREAM registry (control.go) — the count of streams
	// this process is holding right now, which is the only number an operator can
	// read after a drain expires.
	//
	// IT IS A FOURTH FIELD, and the plan named three, so the deviation is stated
	// rather than buried: the registry has to be reachable from the shutdown log
	// line Task 7 writes, the only way to reach it is a Deps field, and Task 7
	// owns NEITHER routes.go NOR server.go's field block. Naming it here means
	// Task 7 reads it and edits no file this card owns. The handler takes it from
	// here too rather than constructing one, so there is exactly one registry per
	// process and the count is the count.
	Streams *controlStreamRegistry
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

// controlReady reports whether this collaborator set is wired enough to serve a
// control session: all three collaborators present.
//
// ALL THREE AND NOT ONE, because a partially wired control surface is not a state
// worth representing — that is the reason ControlDeps is a struct rather than three
// Deps fields, and this method is where the reason becomes a check. A nil Auth
// cannot authorise, a nil Presence cannot answer "is the Target live", and a nil
// Store cannot record what was asked; a stream that opened on any one of those
// would be a session lever cannot vouch for.
//
// THE RECHECK INTERVAL IS NOT CHECKED, and the reason is that a zero there IS a
// deployment state — nobody set LEVER_CONTROL_RECHECK_INTERVAL — rather than a
// wiring bug, so controlRecheckInterval resolves it to 30 s instead of refusing it.
func (c *ControlDeps) controlReady() bool {
	if c == nil {
		return false
	}
	return c.Auth != nil && c.Store != nil && c.Presence != nil
}
