// Package server is lever's HTTP edge: the chi router, the middleware every
// request passes through, and the handlers.
//
// A Server is built once at boot from a Config, a logger and a Deps struct of
// collaborators, and it is immutable after that — chi builds its routing tree
// at construction and only reads it while serving, so one Server may serve any
// number of concurrent requests.
//
// Handlers reach the outside world only through Deps. They never import pgx:
// persistence is a method on store.Store, which is what allows the whole
// router to be exercised in tests against store.Disabled with no database
// running. See ARCHITECTURE.md for the dependency rule this follows.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/notify"
	"github.com/archimedes-codes/lever/internal/ratelimit"
	"github.com/archimedes-codes/lever/internal/store"
)

// defaultShutdownTimeout bounds the graceful shutdown that ctx cancellation
// triggers inside Serve when the config supplies no ShutdownTimeout of its own.
// It matches config's default LEVER_SHUTDOWN_TIMEOUT; main always passes the
// configured value.
const defaultShutdownTimeout = 10 * time.Second

// Deps are the collaborators a Server serves requests with. Every field is
// optional except Store: the routes that need a missing collaborator answer
// 501 or 503 rather than pretending to work, which is what lets the skeleton
// boot before the features exist.
type Deps struct {
	// Store is the persistence seam. Required — a nil Store is rejected by
	// New rather than discovered on the first request.
	Store store.Store

	// Notifier delivers outbound notifications. When nil the server uses
	// notify.Log, so a deployment with no SMTP still records what it would
	// have sent instead of dropping it.
	//
	// IT IS THE ONE COLLABORATOR WITH A DEFAULT RATHER THAN A NIL ANSWER, and the
	// consequence for the notifications routes is worth stating because it is the
	// opposite of every other field here: there is NO "no notifier" 503 branch to
	// write, because New below cannot leave this nil. Answering 503 when
	// LEVER_SMTP_HOST is unset would make every default deployment fail every
	// notification, which contradicts README's boot property — with no SMTP
	// configured lever boots and the notification is LOGGED.
	Notifier notify.Notifier

	// NotifierAddress resolves WHO the real notification route mails: the
	// authenticated device's owner, by their own verified address. When nil, POST
	// /v1/notifications answers 503 — there is no database, so no owner's address
	// can be resolved — while POST /v1/notifications/test still works, because the
	// probe takes its address from the request and needs no owner at all.
	//
	// IT IS AN INTERFACE ON SettingsStore'S AND SyncStore'S REASON, and it is the
	// HANDLER's seam rather than a service→store one: internal/server may import
	// internal/store and does, so no NotifyService type is declared here and
	// cmd/lever wires *store.PG's method straight in with no adapter. What the
	// interface buys is the arms a poolless store cannot reach — a recipient MISS
	// (204, and the notifier uncalled) and a driver failure behind the lookup (500,
	// never 502) — which store.NewDisabled() answers with ErrDisabled for both.
	//
	// The nil is still a REAL nil: cmd/lever leaves the field unset when there is
	// no *store.PG, so the typed-nil hazard SettingsStore's doc names cannot arise.
	NotifierAddress NotifierAddress

	// NotificationQueue durably accepts a notification for background delivery.
	// Nil means there is no queue — no database — and POST /v1/notifications then
	// falls back to the synchronous send it makes today, because a deployment with
	// no database answers 503 before this is reached anyway (NotifierAddress is
	// nil on that path).
	//
	// THREE arguments and no notBefore and no maxAttempts: both columns carry the
	// right default (0009_notification_queue.sql) and the one caller has no reason
	// to delay. store.PG satisfies this structurally, so cmd/lever needs no
	// adapter — the NotifierAddress precedent (cmd/lever/notifications.go).
	//
	// WHY AN INTERFACE AT ALL WHEN THE IMPLEMENTATION IS ONE METHOD ON *store.PG:
	// the same two reasons SettingsStore's and SyncStore's docs give, and the third
	// is specific to this field. A poolless *store.PG cannot answer a successful
	// enqueue, so neither the 202 nor the 502 arm is reachable from a unit test over
	// store.NewDisabled() — and both are statuses this route answers.
	//
	// THE NIL IS A REAL ANSWER AND NOT A MISSING WIRING. submitNotification's nil
	// check sits AFTER the address resolution, so the no-database 503 arm fires
	// first and a nil queue can only be reached on a deployment that HAS a database
	// and no queue — which is not a state cmd/lever builds today. Leaving the field
	// nil is what keeps the pre-queue behaviour testable rather than deleted.
	//
	// THE TYPE IS DECLARED IN handlers_notifications.go AND NOT HERE, on
	// NotifierAddress's stated ground: the seam is declared WHERE IT IS CONSUMED
	// (ARCHITECTURE.md), and a reader holding that file sees the interface and the
	// handlers that reach through it in one pass. server.go holds the FIELD.
	NotificationQueue NotificationQueue

	// Verifier resolves bearer tokens to devices on protected routes. When nil,
	// auth.RequireDeviceToken falls back to unconfiguredVerifier and answers 503
	// for every request on a protected route: no credential is checked, because
	// there is no database to check it against. A WIRED verifier that answers 503
	// is a different fact — the lookup could not be performed, usually a database
	// that is down — and both reach the client as the same fixed "token lookup
	// failed", which is deliberate: the status says "we could not authenticate
	// you" and nothing more, so a client cannot tell an outage from a
	// misconfiguration. In production the verifier is always wired when a
	// database is configured: cmd/lever's buildPairing returns a tokenVerifier
	// adapter WRAPPING a *PairingService, deliberately — the adapter is where a
	// device miss becomes auth.ErrInvalidToken, and
	// TestBuildPairingWiresAVerifierThatIsNotABareService pins that it stays an
	// adapter. So the nil case is a no-database deployment, not an unbuilt one.
	Verifier auth.TokenVerifier

	// Pairing mints and claims pairing codes. When nil, POST /v1/pairing/claim
	// answers 503: no database is configured, so no code can be stored or
	// consumed and a claim cannot succeed. Unlike Verifier, it is a concrete
	// pointer rather than an interface, so the nil the handler tests for can
	// only ever be a real nil — auth.NewPairingService is the sole
	// constructor and returns either a usable service or nothing.
	Pairing *auth.PairingService

	// Devices reads a device's own row and is the collaborator the
	// self-management routes reach. When nil, GET and DELETE /v1/devices/current
	// answer 503: no database is configured, so there is no row to read and no
	// revocation to stamp. Like Pairing it is a concrete pointer rather than an
	// interface, so the nil the handler tests for can only ever be a real nil.
	Devices *auth.DeviceService

	// Settings reads and writes one user's sealed settings document, and is the
	// collaborator the two /v1/settings routes reach. When nil, GET and PUT
	// /v1/settings answer 503: there is no database to read the row from OR no
	// LEVER_SETTINGS_MASTER_KEY to open the row with, and those are the two facts
	// that make it nil — server.NewSettingsService returns nil when either half is
	// missing, and cmd/lever's buildSettingsService decides whether there is a key
	// at all.
	//
	// IT IS AN INTERFACE, AND THAT IS A DELIBERATE DEPARTURE FROM Pairing AND
	// Devices above, which are concrete pointers "so the nil the handler tests for
	// can only ever be a real nil". Two things forced it, and neither is
	// testability-as-a-excuse:
	//
	//   - There is exactly ONE implementation, *SettingsService, and it is the
	//     one the routes use. The interface exists so a test can drive the arms a
	//     real service cannot reach from a unit test: a stale CAS (412), an
	//     undecryptable row, a store failure after authentication. Every one of
	//     those is a real status the plan names, and every one of them is
	//     unreachable over a poolless *store.PG, which answers ErrDisabled for
	//     both statements.
	//
	//   - The alternative — a concrete field — cannot be substituted at all, and
	//     the two workarounds were measured rather than assumed. Embedding does
	//     not help, because Deps.Settings is a *SettingsService and a struct that
	//     embeds it is a DIFFERENT type; and a test-only setter on the production
	//     type would put a back door in the package that ships, which is the one
	//     thing this repo's seams exist to avoid.
	//
	// THE NIL IS STILL A REAL NIL, which is the property the concrete fields above
	// were buying: buildSettingsService returns nil when either half is missing,
	// and nothing else in the tree can produce a non-nil interface value, so a
	// deployment with no database or no key answers 503 rather than panicking. The
	// one hazard an interface adds is a TYPED nil — a non-nil interface holding a
	// nil *SettingsService — and NewSettingsService's nil return is what keeps
	// that unreachable: it returns an untyped nil for both halves.
	//
	// It is also the one collaborator that pairs TWO things — the store and the
	// cipher — and holding them together is the point: the handler then never sees
	// a plaintext byte, because Get opens and hands the document to the response
	// writer inside one call and Put seals before the store sees anything.
	Settings SettingsStore

	// Sync is the total-sync collaborator: N sealed records per user, one
	// monotonic version sequence per user, one wrapped recovery key per user,
	// and one atomic corpus snapshot per user — the collaborator the eight
	// /v1/sync routes reach. When nil, every /v1/sync route answers 503: there
	// is no database to read the records from, and that is the ONE fact that
	// makes it nil — unlike Settings there is no second cause, because the
	// server holds CIPHERTEXT ONLY on these routes and needs no key of its own.
	//
	// IT IS AN INTERFACE FOR Settings' REASON AND WITH Settings' SHAPE:
	// exactly one implementation, *SyncService, and the interface exists so a
	// unit test can drive the arms a real poolless *store.PG cannot reach — a
	// truncated pull, a store failure after authentication (500, never 401),
	// a missing vault key. The nil is still a real nil: NewSyncService returns
	// an untyped nil when pg == nil, so the typed-nil hazard this struct's
	// Settings field documents cannot arise here either.
	//
	// WHAT IT HOLDS AND WHAT IT DOES NOT: *store.PG and nothing else. There is
	// no cipher field and there must never be one — the records are sealed
	// client-side (ADR 0007) and the server's whole job is to move opaque
	// bytes. Adding a Seal or an Open call on this route would be adding a
	// decrypt path to a route whose contract is that the server cannot read
	// the records; sync_service.go's file header is the guard.
	Sync SyncStore

	// Limiter bounds how many claim attempts one client address may make, and
	// is consulted on POST /v1/pairing/claim ONLY. When nil the claim route
	// carries no budget at all — the same degrade as Pairing and Verifier, and
	// what keeps the no-database boot property true: with no store there is
	// nothing to budget and /healthz still answers. It is an interface rather
	// than a concrete type so the absence is the answer, not a permissive
	// stand-in: New deliberately does NOT default it (contrast the notifier's
	// defaulting in New below), because a budget nobody configured must not
	// invent one.
	//
	// The budget bounds the RESOURCE cost of a claim, not the odds of guessing
	// one — pairing codes are 256 bits — and its key is the client address
	// ClientIPFrom resolved: the TCP peer, unless LEVER_TRUSTED_PROXIES names a
	// proxy whose X-Forwarded-For lever believes. With no allowlist configured —
	// the default — a header cannot rename the key, so the budget cannot be
	// evaded by sending one. See internal/server/clientip.go.
	Limiter ratelimit.Limiter

	// Control is the remote-control collaborator set: who may drive which Target,
	// the keyed command ledger, the lease registry, and how often a held stream
	// re-reads its Target's row. When nil — more precisely, when any of its three
	// collaborators is nil — every /v1/control route answers 503: there is no
	// database, so there is no ledger to record a command in, no lease to refresh,
	// and no way to re-authorise a session that is already open.
	//
	// IT IS A STRUCT RATHER THAN THREE FIELDS, and the reason is that the control
	// routes are one subject: a partially wired control surface is not a state
	// worth representing, so Deps.Control carries all three or none of them. The
	// type is declared in control_seams.go, beside the interfaces it holds, on
	// NotifierAddress's and NotificationQueue's stated ground — a seam is declared
	// where it is CONSUMED — and server.go holds the FIELD.
	//
	// THE NIL IS THE ABSENCE ANSWER AND NOT A PERMISSIVE STAND-IN, on Limiter's
	// stated ground, and New deliberately does NOT default it (contrast the
	// notifier's defaulting in New below). The one default that does live inside
	// it is RecheckInterval's: a zero means 30 s, because nobody setting
	// LEVER_CONTROL_RECHECK_INTERVAL is a deployment state rather than a missing
	// collaborator.
	//
	// THE ONE EXCEPTION IS POST /v1/control/decisions, which answers 403 rather
	// than 503: R3 is a fact about PRINCIPALS — only a human session may answer a
	// permission prompt — and it holds whether or not there is a database. See
	// handlers_control_decisions_denied.go.
	Control ControlDeps

	// Web is the website: the HTML views and the human routes a signed-in
	// browser reaches, mounted at "/" by buildRouter. When nil the mount is
	// skipped entirely and every path outside /v1 and /healthz answers the JSON
	// 404, which is what keeps the no-database, no-OIDC boot property true:
	// /healthz still answers 200 and nothing pretends a login exists.
	//
	// It is a plain http.Handler rather than a *web.Router because internal/server
	// must not import internal/web: the dependency rule runs cmd/lever → server →
	// features, and the website is a feature the composition root hands down, the
	// same way it hands down Deps.Limiter. The composition root builds it and
	// mounts it (cmd/lever/web.go); the two conditions that decide whether it is
	// nil are documented there.
	//
	// Mounting is safe only in one form, and the property it rests on is
	// behavioural rather than version-specific: chi's Mount() copies the ROOT's
	// NotFound and MethodNotAllowed into a *chi.Mux child that has none of its
	// own, so a mounted chi router keeps those pins. A plain http.Handler with a
	// catch-all swallows them instead, which is why web_mount_test.go pins both
	// halves — that test, not this comment, is the citation.
	//
	// This paragraph used to name the pin it was measured against. Naming a
	// version in a comment rots on the next bump and was replaced by the
	// behaviour it was standing in for; where a version IS cited in this tree,
	// ARCHITECTURE.md cites it once and scope_resolver.go re-verifies its own
	// findings by symbol.
	Web http.Handler

	// Version and Commit identify this build on GET /v1/version. main fills
	// them from the package variables -ldflags -X stamps in.
	Version string
	// Commit is the git SHA Version was built from.
	Commit string
}

// Server owns the HTTP listener, the router and the collaborators behind it.
// Construct it with New; the zero value is not usable.
type Server struct {
	cfg      *config.Config
	logger   *slog.Logger
	deps     Deps
	notifier notify.Notifier
	router   http.Handler

	httpSrv *http.Server

	// mu guards ln, which Serve records so Addr can report the port actually
	// bound when the address asked for port 0.
	mu sync.Mutex
	ln net.Listener
}

// New builds a Server and its router. It performs no I/O: nothing is listened
// on and no database is contacted, so a construction failure is a programming
// or configuration error and nothing else.
//
// A nil logger falls back to slog.Default. A nil cfg or a nil Deps.Store is an
// error — both would otherwise surface as a nil-pointer dereference deep
// inside a request goroutine.
func New(cfg *config.Config, logger *slog.Logger, deps Deps) (*Server, error) {
	switch {
	case cfg == nil:
		return nil, errors.New("server: config is required")
	case cfg.Address == "":
		return nil, errors.New("server: config address is required")
	case deps.Store == nil:
		return nil, errors.New("server: store is required (use store.NewDisabled() for no database)")
	}

	if logger == nil {
		logger = slog.Default()
	}

	// The notifier is defaulted rather than required so a notification can
	// never be dropped silently: with no channel configured the message is
	// logged, which is visible, rather than discarded.
	notifier := deps.Notifier
	if notifier == nil {
		notifier = notify.NewLog(logger)
	}

	s := &Server{
		cfg:      cfg,
		logger:   logger,
		deps:     deps,
		notifier: notifier,
	}
	s.router = s.buildRouter()
	s.httpSrv = s.newHTTPServer()
	return s, nil
}

// Router returns the handler that serves every route. It is the same handler
// Start serves, so a test can drive the real middleware stack and routing
// through httptest without opening a socket.
func (s *Server) Router() http.Handler { return s.router }

// Deps returns the collaborators this Server was built with. Handlers use it;
// callers outside the package get a copy of a value that is already immutable.
func (s *Server) Deps() Deps { return s.deps }

// Notifier returns the notifier handlers should send through — never nil, and
// never the zero value of a channel that is not configured.
func (s *Server) Notifier() notify.Notifier { return s.notifier }

// Logger returns the application logger. Request-scoped handlers should prefer
// slog with the request id from RequestIDFrom.
func (s *Server) Logger() *slog.Logger { return s.logger }

// Addr is the address actually bound, which differs from the configured one
// when the port asked for 0. It is nil until Serve has bound a listener.
func (s *Server) Addr() net.Addr {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.ln == nil {
		return nil
	}
	return s.ln.Addr()
}

// newHTTPServer builds the stdlib server the router runs under.
//
// The timeouts are the ones that defend against a slow or malicious client
// rather than the ones that break a legitimate request: a bounded header read
// and idle keep-alive, with generous body and write budgets. There is no
// WriteTimeout ceiling tight enough to be interesting yet — a later card that
// streams will want to set it per handler.
func (s *Server) newHTTPServer() *http.Server {
	return &http.Server{
		Handler:           s.router,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      90 * time.Second,
		IdleTimeout:       120 * time.Second,
		// MaxHeaderBytes is the stdlib default made explicit: pairing codes and
		// bearer tokens travel in headers, so the cap has to be stated to be
		// reviewable.
		MaxHeaderBytes: 1 << 20,
	}
}

// Start binds cfg.Address and serves until ctx is cancelled, at which point it
// shuts down gracefully within the configured ShutdownTimeout. It returns nil
// on a clean stop and an error describing the failure otherwise.
//
// Address may name port 0; the port actually bound is then readable from Addr
// once the listener exists, which is what a caller embedding lever uses.
func (s *Server) Start(ctx context.Context) error {
	// A ListenConfig rather than net.Listen so a cancelled ctx aborts a bind
	// that is still in flight (slow interface resolution, a paused container
	// start) instead of leaving the process listening on a port nobody will
	// shut down.
	var lc net.ListenConfig
	ln, err := lc.Listen(ctx, "tcp", s.cfg.Address)
	if err != nil {
		return fmt.Errorf("server: listen on %s: %w", s.cfg.Address, err)
	}
	return s.Serve(ctx, ln)
}

// Serve serves the router on ln until ctx is cancelled or the server is
// closed. It blocks; run it in a goroutine if you also need to wait on
// something else.
//
// Cancelling ctx triggers a graceful Shutdown, so callers get one clean exit
// path. A caller-supplied listener is fine and is what a test uses — bind
// 127.0.0.1:0 yourself and read ln.Addr(), because a listener created by Start
// inside a goroutine is not observable until Serve has recorded it.
func (s *Server) Serve(ctx context.Context, ln net.Listener) error {
	s.mu.Lock()
	s.ln = ln
	s.mu.Unlock()

	// stopped closes when the watcher below finishes; returned closes when
	// http.Server.Serve does. Both are needed because the server can be stopped
	// two ways: ctx cancellation, which the watcher drives, or a direct
	// Shutdown by a caller who manages their own lifecycle. Without returned,
	// the watcher would sit on a ctx that will never be cancelled and Serve
	// would never come back after an external Shutdown.
	stopped := make(chan struct{})
	returned := make(chan struct{})

	// THE WATCHER READS LOCALS AND NOT THE STRUCT, and every value it needs is
	// captured HERE, before the goroutine starts, rather than read inside it.
	//
	// WHY. The watcher outlives the caller: it is what performs the drain when ctx is
	// cancelled, and a caller whose Serve has already returned (a failed bind, a test
	// that stopped here) can move on while it runs. Reading s.deps or s.logger from
	// inside it would be a read of shared state after the fact — and `s.deps.Control.
	// Streams.Live()` was a NIL-INTERFACE CALL on that path, which is a SIGSEGV inside
	// argument evaluation: no test can report it, so the whole package dies with a
	// panic rather than a failure. That is how `go test ./cmd/lever/ -count=8 -race`
	// reddened on a no-database boot, where buildControlDeps hands back a zero
	// ControlDeps and Deps.Control.Streams is a nil interface.
	//
	// Capturing the three values removes the after-the-fact read instead of narrowing
	// it: a local cannot be moved by another goroutine, and the nil check on `streams`
	// is the one the log line needs either way.
	//
	// THIS IS THE ONLY GOROUTINE IN THE PACKAGE THAT OUTLIVES ITS CALLER, and a second
	// one MUST CAPTURE THE SAME WAY. MEASURED on this tree:
	// `grep -rnE '^\s*go [a-zA-Z(]' internal/server/*.go | grep -v _test.go` returns
	// exactly one hit — the `go func()` below. Serve is the package's only place that
	// starts a goroutine at all, so nothing else here has had to answer the question
	// this block answers, and a future card adding a second background goroutine has no
	// pointer that the rule exists. Read s.deps or s.logger INSIDE it and the SIGSEGV
	// above is available again, on a path no test can report.
	logger := s.logger
	drainBudget := s.shutdownTimeout()
	streams := s.deps.Control.Streams

	go func() {
		defer close(stopped)
		select {
		case <-ctx.Done():
			// context.Background, deliberately NOT ctx: ctx is cancelled at
			// this exact moment, so deriving from it would give the drain a
			// deadline of zero and turn graceful shutdown into dropped
			// connections.
			shutdownCtx, cancel := context.WithTimeout(context.Background(), drainBudget)
			defer cancel()
			// The error is reported by Serve's return value below; a failure
			// here would be the same failure reported twice.
			//
			// EXCEPT WHEN IT IS NOT, AND THIS IS THE ONE LINE THIS FILE CHANGES
			// FOR THE REMOTE-CONTROL CARD. A drain that runs out of its budget
			// leaves the sessions still holding it exactly where they were:
			// ADR 0012 measured it with a real listener and a 1 s budget —
			// Shutdown returned context deadline exceeded, the client's
			// connection stayed open, and the handler's context was NEVER
			// cancelled. So "a stream was cut at shutdown" is not an observable
			// event and there is nothing to log about it; what IS observable is
			// this return value, and the count beside it, which is how an
			// operator learns the process left sessions hanging.
			//
			// THE COUNT IS BEHIND A NIL CHECK, and the nil is the NO-DATABASE
			// BOOT rather than a defensive fiction: Deps.Control.Streams is an
			// interface field, buildControlDeps answers a zero ControlDeps when
			// there is no store, and Live() on a nil interface is the SIGSEGV
			// this capture was written to make impossible. What the line reports
			// when no registry is wired is the honest answer for that state —
			// zero streams open — and not a second panic on the way out of a
			// shutdown that has already failed.
			if shutdownErr := s.Shutdown(shutdownCtx); shutdownErr != nil { //nolint:contextcheck // deliberately not derived from the cancelled ctx
				openStreams := int64(0)
				if streams != nil {
					openStreams = streams.Live()
				}
				logger.Error("server: shutdown did not drain within its budget",
					"error", shutdownErr,
					"open_control_streams", openStreams,
					"timeout", drainBudget,
				)
			}
		case <-returned:
			// Someone else stopped the server. It has already drained, so
			// there is nothing to do but let Serve return.
		}
	}()

	err := s.httpSrv.Serve(ln)
	close(returned)
	<-stopped

	// http.Server.Shutdown closes the tracked listener, so Serve reports
	// http.ErrServerClosed on the ctx-cancelled path and on the direct-Shutdown
	// path alike. Both are clean stops, not failures.
	if err != nil && !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("server: serve on %s: %w", ln.Addr(), err)
	}
	return nil
}

// shutdownTimeout is how long a ctx-triggered shutdown may take. The config
// owns this number; the default only applies to a Config built by hand without
// one, which is what a test does.
func (s *Server) shutdownTimeout() time.Duration {
	if s.cfg.ShutdownTimeout > 0 {
		return s.cfg.ShutdownTimeout
	}
	return defaultShutdownTimeout
}

// claimTimeout bounds one claim's database work, and ZERO MEANS UNBOUNDED —
// which is the one difference from shutdownTimeout(). A zero ShutdownTimeout
// falls back to defaultShutdownTimeout because a shutdown with no ceiling is
// a hang; a zero claim timeout is a deliberate "do not bound this", matching
// how an unset LEVER_DATABASE_URL means "no store". Do not give it a default.
func (s *Server) claimTimeout() time.Duration {
	return s.cfg.ClaimTimeout
}

// Shutdown stops accepting new connections and waits for in-flight requests to
// finish, bounded by ctx. It is safe to call more than once, and safe to call
// before Serve — http.Server reports no listeners rather than panicking.
//
// It does not close Deps.Store: whoever opened the store closes it, so the
// server cannot strand a pool its caller still holds.
func (s *Server) Shutdown(ctx context.Context) error {
	if err := s.httpSrv.Shutdown(ctx); err != nil {
		return fmt.Errorf("server: shutdown: %w", err)
	}
	return nil
}
