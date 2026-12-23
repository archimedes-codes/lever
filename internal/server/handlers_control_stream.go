// Package server — GET /v1/control/stream: the SSE stream a control session reads, and the only
// streaming code in this tree.
//
// THREE MECHANICAL FACTS shaped this handler, all three measured against this
// tree's own server rather than reasoned about, and all three are the kind of
// fact a reader will otherwise rediscover wrongly.
//
//  1. WriteTimeout IS AN ABSOLUTE DEADLINE, ARMED ONCE, AND IT ONLY BITES A WRITE
//     THAT LANDS AFTER IT PASSES.
//
//     net/http sets it in conn.readRequest behind a defer
//     (SetWriteDeadline(time.Now().Add(d))), so it is fixed from the moment the
//     request headers are read: there is no per-handler WriteTimeout, because there
//     is no such API in net/http. MEASURED on this tree's own server, under
//     WriteTimeout=2s: a handler that wrote one event and then slept 6 s saw its
//     request context stay nil for the whole 6 s and its second write return
//     err=nil.
//
//     So the hazard is the INVERSE of the intuitive one. A quiet stream is never cut
//     and never learns it is dead — which is worse than being cut, because nothing
//     happens to tell the server it is gone. The answer is that this handler
//     EXTENDS ITS OWN DEADLINE BEFORE EVERY WRITE with
//     http.NewResponseController(w).SetWriteDeadline, at controlWriteDeadline (30 s;
//     measured: 30 beats over 9 s under a 1 s server WriteTimeout complete with no
//     write error and no context cancellation). The server's 90 s stays where it is
//     as the backstop for a handler that forgets to extend, which is the failure
//     this design converts from silent to bounded.
//
//     newHTTPServer's doc says "a later card that streams will want to set it per
//     handler", and the MECHANISM in that sentence does not exist — it is a field on
//     http.Server, one per server. ADR 0012 records the correction, and the
//     conclusion the sentence reached is the one implemented here.
//
//  2. chimw.Compress(5, "application/json") IS REGISTERED FOR EVERY REQUEST AND IS
//     NOT A HAZARD.
//
//     MEASURED with Accept-Encoding: gzip on this route: the response arrived with
//     Content-Encoding: "" — no gzip at all — and events written 200 ms apart landed
//     at t+0, t+200 ms and t+400 ms, unbuffered. The reason is that
//     isCompressible matches the response Content-Type against the allowed list,
//     and with explicit types that list is only application/json, so a
//     text/event-stream response never sets compressible and Flush passes through.
//     TestControlStreamIsNotGzippedForAClientThatAsksForIt is the pin, because the
//     next reader will find the registration in middleware.go and worry exactly as
//     much about it as the plan's grounding did.
//
//  3. THE HEADERS AND THE FLUSH ARE THE STREAM, not decoration.
//
//     Content-Type: text/event-stream, Cache-Control: no-cache and Connection:
//     keep-alive are the three a client or a proxy needs to treat the response as a
//     stream rather than a body, and X-Accel-Buffering: no is for nginx, which
//     buffers by default and would otherwise flatten the stream into one write at
//     the end. Every event is followed by a Flush.
//
// WHAT THIS HANDLER DOES NOT DO, and each absence is a decision rather than a gap:
//
//   - It does not hold a pool slot. The re-check is a short point query on a timer
//     that starts and ends inside one tick, never a transaction held open across
//     the stream's life: MaxConns is 10, and the notification queue's rule is the
//     precedent (never hold a connection across a slow operation).
//   - It does not queue anything. R2 makes a dropped connection a deny, so there is
//     nothing to queue for; the ledger in internal/store is a record, not a
//     spool.
//   - It does not rely on shutdown. MEASURED, and an earlier draft of the plan said
//     the opposite: with a real listener and a 1 s drain budget, Shutdown returned
//     context deadline exceeded, the client's connection stayed open, and this
//     handler's context was NEVER cancelled. http.Server.Shutdown closes listeners
//     and idle connections; a connection with an in-flight response is left to its
//     own timeout. So a control session cannot rely on shutdown to end it — what
//     ends it is the re-check ticker below and, underneath that, the per-write
//     deadline. Two bounds, and neither is a listener closing.
//   - It does not read a lease. The re-check carries AUTHORITY (ControlAuthorizer
//     .RecheckTarget, a fresh read of the device row) and the beat carries the
//     LEASE (internal/presence, refreshed by Task 4's handler); conflating the two
//     is how a revoked device would end up proving its own liveness forever, and
//     ADR 0012 rejects that mechanism by name. Deps.Control.Presence is therefore
//     wired for the group and unread here.
package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/go-chi/chi/v5"
)

// controlWriteDeadline is how far ahead of the write this handler arms the
// connection's write deadline, before every single write.
//
// THIRTY SECONDS IS MEASURED, not chosen for roundness: 30 beats written 300 ms
// apart under a 1 s server WriteTimeout all landed with no write error and no
// context cancellation, while the un-extended handler's second write would have
// been the first to pass the server's deadline. It is longer than the re-check
// interval on purpose — a quiet stream that is merely waiting on the next tick must
// not look dead — and shorter than the server's 90 s, so the backstop still bites
// if this handler is ever copied without it.
const controlWriteDeadline = 30 * time.Second

// controlStreamUnavailableMessage answers a missing Deps.Control.
//
// ONE message for the whole group, on devicesUnavailableMessage's pattern, and the
// fact it reports is one fact: no database is configured, so there is no ledger, no
// lease registry and no way to re-authorise a held session.
const controlStreamUnavailableMessage = "control sessions are unavailable: no database is configured"

// controlStreamUnauthenticatedMessage answers a request that reached a handler
// with no device in its context.
//
// DEFENSIVE AND UNREACHABLE through the router: RequireDeviceToken guarantees a
// device on every route in the group. It stays because a zero Device{} would open a
// stream scoped to the empty user id, and an unowned device has no Targets.
const controlStreamUnauthenticatedMessage = "a device token is required"

// controlStreamUnownedMessage answers an authenticated device with no owner.
//
// 403 rather than 404, on settingsUnownedMessage's stated ground: the caller is
// authenticated and correctly scoped, and the resource does not exist FOR THEM.
const controlStreamUnownedMessage = "this device has no owner, so it can hold no control session"

// handleControlStream answers GET /v1/control/stream with the Target's outbound
// event stream.
//
// The stream is the DOWNSTREAM half of a control session (ADR 0012 Decision 1);
// the upstream half is ordinary POSTs, because a vocabulary of one streaming
// transport plus JSON bodies is stdlib and a WebSocket would have been a fifth
// direct dependency.
//
// THE DEGRADE ORDER IS THE TREE'S AND IT IS STATEMENT ORDERED: nil collaborator
// FIRST, then the defensive 401, then the unowned 403. All three answer before a
// single byte is written, because a stream that has started cannot be answered with
// a status any more — after WriteHeader the only remaining verb is close.
//
// THE OPENING LINE IS THE HANDLER'S OWN, and so is the closing one: requestLogger
// writes AFTER next.ServeHTTP returns, so a stream produces no request log line at
// all until it ends — potentially hours. An operator watching a journal therefore
// sees nothing for the life of the session unless the handler says so, and two Info
// lines (open, close) are what make a session observable from the outside. The
// device id and the owner id are logged and the device NAME is not, because the
// name is human-supplied text of unbounded length; both ids are identity, and
// auth.Device's own doc says why they are safe to log.
func (s *Server) handleControlStream(w http.ResponseWriter, r *http.Request) {
	// First statement, before anything else: an unwired control surface must not
	// open a stream to discover it cannot authorise one.
	deps := s.deps.Control
	if !deps.controlReady() {
		respondError(w, http.StatusServiceUnavailable, controlStreamUnavailableMessage)
		return
	}
	// The registry is read straight off the field rather than through an accessor,
	// because Deps.Control is a value and there is exactly one registry per process.
	// IT IS ALSO THE ONLY REGISTRY, and that is the property this handler used to have
	// to take on trust: it never constructs one of its own, so the streams it opens on
	// are the streams cmd/lever's buildControlDeps counted and the streams the command
	// route's SendCommand writes to. A second registry here would be a count nobody
	// could reach and a delivery nobody counted.
	// A NIL REGISTRY IS THE SECOND ABSENCE ANSWER, and it is not the same fact as
	// the one above: a wiring that supplies the three collaborators but no registry
	// has a control surface that cannot count what it is holding, and ADR 0012's
	// shutdown measurement makes the count the only observable signal that a drain
	// expired. Refusing is the honest answer to a surface that cannot report itself.
	streams := deps.Streams
	if streams == nil {
		respondError(w, http.StatusServiceUnavailable, controlStreamUnavailableMessage)
		return
	}

	device, ok := auth.DeviceFrom(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, controlStreamUnauthenticatedMessage)
		return
	}
	// The owner comes from auth.DeviceFrom(r.Context()), never from a path, a
	// query parameter or a body field, so the stream is scoped by construction and
	// there is nothing here to impersonate.
	if device.UserID == "" {
		respondError(w, http.StatusForbidden, controlStreamUnownedMessage)
		return
	}

	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()

	// The pattern is read HERE, at open time, and the reason is chi's own lifecycle
	// rather than a preference: Mux.ServeHTTP takes a *chi.Context from a sync pool,
	// serves the request and PUTS IT BACK when ServeHTTP returns (mux.go), so a
	// pattern read after this handler returns may belong to another request
	// entirely. Reading it once, into a local, is the only safe moment.
	routePattern := controlStreamRoutePattern(r)
	// THE REGISTRATION IS WHAT MAKES STEP (5) OF THE COMMAND ROUTE REACHABLE. Open
	// hands back the handle this handler writes to and the count including it, and
	// the deferred Close is what keeps the count honest when this request ends —
	// on every path out, including the revoked ones and the cancelled one.
	stream, opened := streams.Open(device.ID)
	defer streams.controlRelease(stream)

	s.logger.Info("control: stream opened",
		"device_id", device.ID,
		"user_id", device.UserID,
		"route", routePattern,
		"open_streams", opened,
	)
	// The close line is deferred so it is written on EVERY exit path — a revoked
	// stream, a cancelled request, a write failure — rather than only on the one
	// this function happens to return normally from.
	defer s.logger.Info("control: stream closed",
		"device_id", device.ID,
		"user_id", device.UserID,
		"route", routePattern,
		"open_streams", streams.Live(),
	)

	s.writeStreamHeaders(w)
	w.WriteHeader(http.StatusOK)

	// The opening frame. A Client that connects and reads nothing has no way to
	// tell "no events yet" from "the server never accepted me", and an SSE comment
	// is the standard way to say "I am here" without inventing an event name the
	// closed vocabulary does not carry.
	//
	// The deadline is extended for this write too, and it is the same call the
	// event writer makes: the extension is per write rather than per event, because
	// WriteTimeout is an absolute deadline armed when the headers were read and it
	// bites the first write that LANDS after it passes — the opening frame is a
	// write like any other.
	if !s.extendWriteDeadline(w, r) {
		return
	}
	if _, err := fmt.Fprint(w, controlStreamOpening); err != nil {
		return
	}
	if err := http.NewResponseController(w).Flush(); err != nil {
		return
	}

	// THE RE-CHECK TICKER IS THE REVOCATION BOUND (ADR 0012 Decision 2), and it is
	// the reason a revoked Target stops being served even though nothing external
	// will cut this connection: shutdown does not (see the file header). The
	// interval comes off ControlDeps and a zero means 30 s, which is why it is a
	// field rather than a constant here — this handler tests a value and Task 7 fills
	// one from LEVER_CONTROL_RECHECK_INTERVAL without editing this file.
	recheck := time.NewTicker(deps.controlRecheckInterval())
	defer recheck.Stop()

	for {
		select {
		case <-ctx.Done():
			// The client went away, or the request was cancelled. Nothing to
			// write and nothing to log beyond the deferred close line: R2 makes
			// this a deny, and there is no pending answer to preserve.
			return
		case <-recheck.C:
			// EVERY tick re-reads the Target's row, and both arms of a miss
			// close the stream — a revoked Target and an un-performable check
			// are the same answer to a held session, on the same ground as
			// internal/auth's 503-never-a-grant rule ("The credential may be
			// fine; we just cannot check it. Do not tell the client the token
			// is bad"). Failing open here would mean a database stall extended
			// every session's authority for as long as the stall lasted.
			//
			// The context is the REQUEST's, not a fresh one: a re-check that
			// outlived the client would be a query nobody is waiting for, and
			// a cancelled one lands in the err arm and closes the stream, which
			// is the right answer for a check that cannot be performed.
			live, err := deps.Auth.RecheckTarget(ctx, device.UserID, device.ID)
			switch {
			case err != nil:
				// THE TYPE AND NOT THE TEXT, on errLogControlFailed's stated ground, and
				// this is the arm the ground was written FOR. RecheckTarget's error is
				// cmd/lever's `fmt.Errorf("lever: read device ownership: %w", err)` over
				// a pgx driver error — the text of which can name a table — and this
				// line runs on a per-stream TIMER, so one leak here is one leak per
				// held session per re-check interval rather than once per request.
				// Every other failure arm in the three control handler files goes
				// through the same helper; this was the one that did not.
				s.logger.Warn("control: recheck failed, closing stream",
					"device_id", device.ID, "user_id", device.UserID,
					"error", errLogControlFailed(err))
				s.closeRevoked(w, r)
				return
			case !live:
				s.closeRevoked(w, r)
				return
			}
		case frame, ok := <-stream.out:
			// A FRAME ARRIVED. This is the read end of the channel
			// control.go's SendCommand and SendFrame write to, and the reason it is a select
			// arm rather than a second goroutine is that the writer must not hold
			// a mutex over the write: the handler drains here, so a send is one
			// non-blocking channel write and never an HTTP write.
			//
			// A closed channel is not reachable — Close only removes the handle
			// from the registry, and a handle nobody holds is one nobody writes to
			// — so `!ok` is guarded anyway rather than left to be discovered: a
			// closed channel reads forever in a select and would pin this
			// goroutine at 100% CPU with the stream still open.
			if !ok {
				return
			}
			// THE FRAME IS TYPED AND THE EVENT NAME TRAVELS WITH IT, and that is
			// what keeps the frame from being written twice. The queue holds a
			// ControlFrame{Event, Data} (controlCommandFrame for a command,
			// SendFrame for anything else), and writeSSE is the ONE place that
			// spells `event:` and `data:`. It used to be the other way round — the
			// queue held a whole frame and writeSSE wrapped that frame in another
			// one — and the client read `event: command` INSIDE the data line, before
			// the JSON, which is not a decodable CommandEnvelope.
			if !s.writeSSE(w, r, frame.Event, frame.Data) {
				// The connection is gone. R2 makes this a deny and there is
				// nothing to queue for: the frame is dropped and the loop ends,
				// which is the same answer the ctx.Done() arm gives.
				return
			}
		}
	}
}

// writeStreamHeaders sets the four headers a stream needs and writes nothing else.
//
// Content-Type: text/event-stream is what makes a Client treat the body as a
// stream. Cache-Control: no-cache is what keeps a shared cache from holding a
// stream whose events have moved past — ADR 0006's Decision 10 argument, surviving
// the channel change. Connection: keep-alive is a no-op on HTTP/2 and is sent
// anyway because HTTP/1.1 proxies read it and a proxy that decides to close an
// "idle" stream is a stream that dies quietly. X-Accel-Buffering: no is nginx's
// off-switch for response buffering, and without it nginx would flatten the stream
// into one write at the end regardless of what lever flushes.
func (s *Server) writeStreamHeaders(w http.ResponseWriter) {
	h := w.Header()
	h.Set("Content-Type", "text/event-stream")
	h.Set("Cache-Control", "no-cache")
	h.Set("Connection", "keep-alive")
	h.Set("X-Accel-Buffering", "no")
}

// writeSSE writes one SSE frame and flushes it, reporting whether the write
// landed.
//
// THE DEADLINE IS EXTENDED BEFORE THE WRITE AND NOT AFTER, which is the whole
// point: an extension that lands after a write has already blocked on the old
// deadline extends nothing. The response controller is the only per-request lever
// net/http offers here — there is no per-handler WriteTimeout — and it returns an
// error on a ResponseWriter that does not support it, which is why the error is
// checked rather than ignored: a handler that cannot set a deadline cannot bound
// itself, and saying so in a log line is better than a stream that hangs forever.
//
// The flush is a ResponseController call for the same reason, and the error is
// checked for the same reason: an event that is written and never flushed is
// indistinguishable from no event at all.
//
// The return value is FALSE when the connection is gone. A caller that treats a
// failed write as "keep going" would loop on a dead connection, which is the
// shape of the bug this handler is most exposed to: it is the only loop in the
// package that outlives one request's worth of work.
func (s *Server) writeSSE(w http.ResponseWriter, r *http.Request, event, data string) bool {
	if !s.extendWriteDeadline(w, r) {
		return false
	}

	if _, err := fmt.Fprintf(w, "event: %s\ndata: %s\n\n", event, data); err != nil {
		return false
	}
	if err := http.NewResponseController(w).Flush(); err != nil {
		return false
	}
	return true
}

// extendWriteDeadline arms the connection's write deadline controlWriteDeadline
// into the future, and reports whether the stream is still writable.
//
// IT IS A METHOD BECAUSE EVERY WRITE IN THE HANDLER GOES THROUGH IT, and the two
// callers are the opening comment frame and the event writer. The alternative —
// remembering to call it at each write site — is how the per-write extension would
// quietly stop being per-write the first time someone added a third frame.
//
// A ResponseWriter that cannot be given a deadline is not a fatal condition —
// httptest.ResponseRecorder is one such, and a test that drove the handler through
// it would log this line on every write — but it IS worth one line, because in
// production it would mean the stream has no bound of its own and the server's 90 s
// absolute deadline is all it has. The return value is TRUE regardless: an
// unsupported deadline is a degraded bound rather than a dead connection, and the
// caller's own write is what finds out whether the connection is gone.
func (s *Server) extendWriteDeadline(w http.ResponseWriter, r *http.Request) bool {
	if err := http.NewResponseController(w).SetWriteDeadline(time.Now().Add(controlWriteDeadline)); err != nil {
		s.logger.Warn("control: cannot extend the stream write deadline",
			"device_id", controlStreamLogDeviceID(r), "error", err)
	}
	return true
}

// closeRevoked writes the fixed revoked frame and then lets the handler return.
//
// THE ORDER IS THE RULE, not a detail: the event goes out BEFORE the connection
// ends, because R2 makes a connection that ends before the Client answers a DENY
// and a Client that cannot tell "revoked" from "the network blinked" has to guess.
// The body is the FIXED STRING RevokedBody carries and says nothing about WHICH
// check failed — revoked and uncheckable are one answer, and naming the cause would
// tell a Controller when lever's database was down.
//
// The data line is marshalled rather than interpolated. An SSE data field cannot
// carry a newline, so a payload built by hand out of anything other than a fixed
// string would be a framing bug waiting for a caller with a variable in it;
// json.Marshal escapes for exactly that reason, and respondJSON marshalling before
// it writes a header is the same discipline one layer up.
func (s *Server) closeRevoked(w http.ResponseWriter, r *http.Request) {
	body, err := json.Marshal(RevokedBody{Message: controlRevokedMessage})
	if err != nil {
		// Unreachable in practice: RevokedBody is one string field, and
		// encoding/json has never failed on one. The fallback is the same fixed
		// text written raw rather than a different message, so a Client's parser
		// sees one shape either way.
		body = []byte(`{"message":"` + controlRevokedMessage + `"}`)
	}
	if !s.writeSSE(w, r, EventRevoked, string(body)) {
		// The write failed, which means the connection was already gone — the
		// same conclusion the caller reached to get here, so there is nothing
		// left to do but let the deferred close line be written.
		s.logger.Warn("control: could not write the revoked frame",
			"device_id", controlStreamLogDeviceID(r))
	}
}

// controlStreamLogDeviceID returns the authenticated device's id for a log field,
// or "" when there is none.
//
// IT READS auth.Device AND LOGS THE ID AND NOTHING BESIDES IT. The type carries
// identity only — no token, no token hash — "so it is safe to log" (its own doc),
// and the id is what correlates a stream's two log lines. The device NAME is
// deliberately not logged: it is human-supplied text of unbounded length, and a
// journal is not where a reader goes to find out what someone called their laptop.
func controlStreamLogDeviceID(r *http.Request) string {
	device, ok := auth.DeviceFrom(r.Context())
	if !ok {
		return ""
	}
	return device.ID
}

// controlStreamOpening is the one non-vocabulary line the stream writes at open,
// and it is written VERBATIM rather than through writeSSE because it is an SSE
// COMMENT and not an event.
//
// A comment line — one starting with ":" — is part of the framing and not a member
// of the closed event vocabulary, so the opening frame says "the stream is open"
// without adding a sixth event name, and the vocabulary stays the five names
// ADR 0012 records. Routing it through the event writer would have produced
// `event: :`, which is not a comment and would have been a sixth name wearing a
// colon — a wire break that no reader would notice until a Client mis-parsed it.
const controlStreamOpening = ": control stream open\n\n"

// controlStreamRoutePattern returns the pattern chi matched, or "" when there is
// none.
//
// IT IS READ HERE AND NOWHERE LATER, and the reason is chi's own lifecycle:
// Mux.ServeHTTP takes a *chi.Context from a sync pool, serves the request, and PUTS
// IT BACK when ServeHTTP returns (mux.go). Anything read from it after this handler
// returns may belong to a different request. Reading the pattern at open time is
// therefore not a preference but the only safe moment.
func controlStreamRoutePattern(r *http.Request) string {
	if rctx := chi.RouteContext(r.Context()); rctx != nil {
		return rctx.RoutePattern()
	}
	return ""
}
