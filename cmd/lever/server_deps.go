// The one place the HTTP edge's dependencies are assembled.
//
// SPLIT OUT OF main.go ON THE CARD THAT LANDED THE NOTIFICATION QUEUE, and the reason
// is AGENTS.md's file-size rule rather than a preference: main.go crossed 600 lines in
// the commit that gave the route its queue, and "a file you are about to grow past
// ~600 lines is split in the same commit that grows it" means the split is part of the
// change while the reason is still obvious. It is the SECOND split main.go needed —
// web.go, notifications.go, sync.go, settings.go and login_budget.go are the
// composition root's other one-subject-per-file siblings — and the seam is the same one
// they took: a builder named for the collaborator set it produces.
//
// WHAT MOVED AND WHAT DID NOT. Only the `server.Deps` LITERAL moved, with every comment
// that explains a field, and no line of it was reworded on the way: the argument for
// each field is the argument buildApp has always made, and a reader who greps for
// "why is Sync nil" finds the same paragraph they would have found in main.go. What did
// NOT move is buildApp itself, which still owns the order the collaborators are built
// in — that order is the file's subject, and this file is one field of its output.
//
// WHY A STRUCT OF ARGUMENTS RATHER THAN FOURTEEN PARAMETERS. serverDepsArgs is the
// composition root's own record of what buildApp has by the time it assembles Deps,
// and a fourteen-parameter function is a call site that cannot be read without counting
// arguments. The struct is unexported, has exactly one construction site and one
// reader, and every field's doc points at the buildApp line that fills it.
//
// WHAT IS STILL HERE AND WHAT MOVED NEXT. The `server.Deps` LITERAL and
// serverDepsArgs stayed in this file; what MOVED OUT on the remote-control card is
// the builder that assembles the ControlDeps half — buildControlDeps in
// presence_control_deps.go, beside the authorizer and the sweeper it wires — because
// main.go had 36 lines of headroom against AGENTS.md's tripwire and the composition
// root's own rule is "if this does not fit, extract rather than append". This file
// is the in-tree precedent for that extraction: it was split out of main.go on the
// card that landed the notification queue, for the same reason.

package main

import (
	"net/http"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/presence"
	"github.com/archimedes-codes/lever/internal/ratelimit"
	"github.com/archimedes-codes/lever/internal/server"
	"github.com/archimedes-codes/lever/internal/store"
)

// serverDepsArgs is what buildApp hands to buildServerDeps: every collaborator it has
// built, in the order it built them, with the two build identity strings beside them.
type serverDepsArgs struct {
	// store is the persistence seam, open and owned by the caller.
	store store.Store
	// notifier is the channel notifications go out over. It is never nil, and on the
	// queued path it is what a nil Deps.NotificationQueue falls back to.
	notifier notify.Notifier
	// pairing is the claim handler's service, and verifier is the adapter over it.
	pairing  *auth.PairingService
	verifier auth.TokenVerifier
	// devices is the self-management service over the same *store.PG.
	devices *auth.DeviceService
	// settings is the cipher-backed settings collaborator.
	settings *server.SettingsService
	// sync is the total-sync collaborator, which holds ciphertext only.
	sync *server.SyncService
	// notifyAddress resolves WHO the real notification route notifies.
	notifyAddress server.NotifierAddress
	// notifyEnqueue is the one-method queue collaborator the route writes a row
	// through: the *store.PG, with no adapter.
	notifyEnqueue server.NotificationQueue
	// limiter is the claim attempt budget, built from configuration alone.
	limiter ratelimit.Limiter
	// presence is the ONE lease registry the process holds, and it is handed to two
	// consumers: server.Deps.Control.Presence through the `control` field below, and
	// the website's Presence seam through buildWeb's argument. It is a concrete
	// *presence.Memory for the reason the other collaborators are: presence.New is
	// the sole constructor and buildApp builds one value.
	presence *presence.Memory
	// control is the remote-control collaborator set: the authorizer, the ledger, the
	// registry above and the re-check interval. It is a struct rather than four
	// arguments because Deps.Control is one — a partially wired control surface is not
	// a state server.Deps' own doc will represent, so the whole set is built in one
	// place (buildControlDeps in presence_control_deps.go) and passed in whole.
	control server.ControlDeps
	// web is the website, mounted at "/" by buildRouter. It is a plain http.Handler
	// rather than a *web.Router, on Deps.Web's stated ground: the website is NOT an
	// import of internal/server.
	web http.Handler

	// version and commit are the build identity the /v1/version route reports.
	version string
	commit  string
}

// buildServerDeps assembles the injection point the HTTP edge is built from.
//
// ONE FUNCTION RATHER THAN A LITERAL INSIDE buildApp, and the reason is the line count
// this file's header gives. The comments below are the argument buildApp made for each
// field before the move, unchanged: they are the reason a future reader does not have to
// re-derive why seven of these fields are nil together.
func buildServerDeps(args serverDepsArgs) server.Deps {
	return server.Deps{
		Store:    args.store,
		Notifier: args.notifier,
		// Pairing is the service, because server.Deps.Pairing is a concrete
		// *auth.PairingService. Verifier is tokenVerifier over that same
		// service, because the middleware calls a TokenVerifier directly
		// and that is the call the device-miss translation has to sit on —
		// and because the wrapper's type, not the service's, is what makes
		// the translation impossible to bypass (see buildPairing).
		//
		// Pairing, Verifier and Devices are nil together when
		// LEVER_DATABASE_URL is unset: all three need a *store.PG and
		// store.Open returned store.Disabled. Then POST /v1/pairing/claim
		// and the two /v1/devices/current routes answer 503, and a
		// protected route answers 503 with a bearer token and 401 without
		// one — never a plausible fake, and never a 401 for a token that
		// was merely never checked.
		Pairing:  args.pairing,
		Verifier: args.verifier,
		// Devices is the self-management service over the SAME *store.PG,
		// passed straight through: *store.PG satisfies auth.DeviceReader
		// structurally, so there is no adapter here and there must not be
		// one. pairingStoreAdapter exists to translate ONE method's miss
		// (pgx.ErrNoRows → auth.ErrInvalidToken); the device read's miss
		// needs no translation — a miss on an AUTHENTICATED device means
		// the row vanished between authentication and the read, which is a
		// server-side fact the handler answers with a 500, not a 401. A
		// second adapter would be a second policy.
		Devices: args.devices,
		// Settings pairs the cipher buildSettings built with the SAME
		// *store.PG buildDevices received, and it is nil for either of
		// the two causes Deps.Settings names: no database, or no
		// LEVER_SETTINGS_MASTER_KEY. Both halves are built together or
		// neither is, which is what server.NewSettingsService's nil
		// branch enforces — so GET and PUT /v1/settings answer 503 for
		// exactly those two deployment states and for nothing else.
		Settings: args.settings,
		// Sync is the total-sync collaborator over the SAME *store.PG
		// buildDevices received. It is nil for ONE cause — no database —
		// and that is the interesting fact: there is NO SECOND nil cause
		// and NO new env var and NO new secret, because the server holds
		// CIPHERTEXT ONLY on this route. The records are sealed
		// client-side under a vault key the client derives (ADR 0007),
		// so unlike Settings there is no LEVER_SYNC_MASTER_KEY to forget
		// and nothing for this line to decode: the absence of a key is
		// the design, not an omission.
		Sync: args.sync,
		// NotifierAddress resolves WHO the real notification route mails: the
		// authenticated device's owner, by their own verified address. It is the
		// *store.PG straight through, with NO adapter between here and
		// store.PG.NotifyAddress, and the absence is the design rather than an
		// omission: internal/server may import internal/store, so a NotifyService
		// type would be "a second type that buys nothing" — the argument
		// settings_service.go and sync_service.go make for their own service types,
		// turned around because this collaborator has no cipher and no canonicalisation
		// to hold together. What Deps.NotifierAddress IS an interface for is the
		// handler's testability, which is SettingsStore's and SyncStore's reason and a
		// different question from this line.
		//
		// It is nil for ONE cause — no database — and then POST /v1/notifications
		// answers 503 while POST /v1/notifications/test still works, because the
		// probe takes its address from the request and needs no owner.
		//
		// THE NOTIFIER IS NOT WIRED HERE AND CANNOT BE: there is no "no notifier"
		// branch to write, because server.New defaults Deps.Notifier to notify.Log
		// above and the app.notifier field is that same value. A deployment with no
		// LEVER_SMTP_HOST logs the notification rather than failing it.
		NotifierAddress: args.notifyAddress,
		// THE QUEUE FIELD, AND IT IS THE LINE THAT MAKES THE 202 REAL. Nothing
		// assigned it before this card, so the route always fell back to the
		// synchronous send no matter how good the worker was. It is nil for the
		// ONE cause server.go's doc names — no database — and the enqueuer is the
		// SAME *store.PG app.notifyQueue was built over, so the route that writes a
		// row and the goroutine that claims one cannot be wired to different stores.
		//
		// IT IS THE *store.PG AND NOT THE *notify.Queue, because this field is ONE
		// METHOD (EnqueueNotification) and the worker needs notify.NewQueue's five
		// arguments: Deps' own doc says "store.PG satisfies this structurally, so
		// cmd/lever needs no adapter", and this line is that sentence honoured.
		//
		// A REAL nil rather than an interface holding a nil pointer, which is what
		// notifyQueueFor exists to guarantee: submitNotification's nil check is
		// `!= nil`, and a typed nil would pass it and hand the route a queue that
		// panics on the first enqueue.
		NotificationQueue: args.notifyEnqueue,
		// The attempt budget is built from configuration alone, so it is
		// NOT tied to the database the way the three above are: "no budget"
		// is a stated configuration (a zero LEVER_CLAIM_BURST or
		// LEVER_CLAIM_INTERVAL), not a side effect of having no store. A
		// nil Limiter means POST /v1/pairing/claim carries no budget at all
		// (see buildLimiter).
		Limiter: args.limiter,
		// Control is the remote-control collaborator set, and it is built as ONE
		// value by buildControlDeps in presence_control_deps.go rather than field by
		// field here, because Deps.Control is a struct and a partially wired control
		// surface is not a state internal/server's own doc will represent. The registry
		// inside it is the SAME *presence.Memory the website's Presence seam is built
		// over — args.presence and buildWeb's argument are one value from one line in
		// buildApp — so the API and the page cannot disagree about which registry is
		// live.
		//
		// It is a zero ControlDeps when there is no database: controlReady() then
		// reports false and every /v1/control route answers 503, which is the same
		// answer Pairing, Verifier and Devices already give for the same cause.
		Control: args.control,
		// Web is the website, mounted at "/" by buildRouter. Nil means the
		// mount is skipped and every path outside /v1 and /healthz answers
		// the JSON 404, which is what keeps the no-database boot property
		// true: /healthz still answers 200 and nothing pretends a login
		// exists.
		Web:     args.web,
		Version: args.version,
		Commit:  args.commit,
	}
}
