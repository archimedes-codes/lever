package server

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"runtime/debug"
	"time"

	"github.com/go-chi/chi/v5"
	chimw "github.com/go-chi/chi/v5/middleware"
)

// requestIDHeader is the header a proxy or client may use to carry its own
// correlation id into lever, and the header lever echoes the resolved id back
// on. A caller that supplies one gets its own id in our logs, which is the
// whole point of a correlation id.
const requestIDHeader = "X-Request-ID"

// requestIDBytes is the entropy behind a generated request id. It is a log
// correlation token, not a credential, so 16 bytes is plenty.
const requestIDBytes = 16

// contextKeyRequestID keys the request id in a request context. The type is
// unexported so no other package can collide with it.
type contextKeyRequestID int

// contextKeyRequestIDValue is the single key used for the request id.
const contextKeyRequestIDValue contextKeyRequestID = iota

// RequestIDFrom returns the request id the middleware attached to ctx, or the
// empty string when the request never passed through it (which happens in unit
// tests that call a handler directly).
func RequestIDFrom(ctx context.Context) string {
	id, _ := ctx.Value(contextKeyRequestIDValue).(string)
	return id
}

// buildMiddlewareChain returns the middleware every request runs through, in
// the order it runs:
//
//  1. requestID     — adopt or mint the correlation id, echo it back
//  2. clientAddress — resolve the client address from the TCP peer, plus
//     X-Forwarded-For only from a peer in trustedProxies
//  3. requestLogger — one structured record per request
//  4. recoverer     — a handler panic becomes a 500, logged
//  5. Compress      — gzip JSON for clients that ask for it
//
// The order matters twice over. The request id comes first so every later
// layer, including the panic log, can attribute its output to one request. The
// logger sits outside the recoverer so a request that panics is still logged —
// with a 500 — instead of vanishing from the log exactly when it is most
// interesting. The client address comes before the logger because that is what
// logs it.
//
// Layer 2 is resolveClientIP, and it is here rather than chimw.RealIP because
// RealIP reads X-Forwarded-For, X-Real-IP and True-Client-IP from anybody who
// sends them and overwrites r.RemoteAddr with the leftmost of the chain. That is
// only correct behind a reverse proxy that overwrites the headers, lever does not
// know whether it is behind one, and chi deprecates it for exactly that reason
// (GHSA-3fxj-6jh8-hvhx names rate-limit evasion). resolveClientIP believes the
// headers only from a peer in trustedProxies and walks the chain right to left,
// and it leaves r.RemoteAddr alone — see its doc comment.
//
// trustedProxies is a parameter rather than a Config field read at request time
// so this function stays pure: one slice in, one middleware out, and a test can
// build either half of the trust rule without constructing a Server. An empty
// slice means trust nothing, which is the default with no LEVER_TRUSTED_PROXIES
// set.
func buildMiddlewareChain(logger *slog.Logger, trustedProxies []netip.Prefix) func(http.Handler) http.Handler {
	if logger == nil {
		logger = slog.Default()
	}
	return chi.Chain(
		requestID,
		resolveClientIP(trustedProxies),
		requestLogger(logger),
		recoverer(logger),
		chimw.Compress(5, "application/json"),
	).Handler
}

// requestID adopts the caller's X-Request-ID or mints one, stores it on the
// context, and sets it on the response so a client can match its request to our
// log line. The incoming value is length-capped: it comes from an untrusted
// header and lands in every log record for the request.
func requestID(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.Header.Get(requestIDHeader)
		if len(id) == 0 || len(id) > maxRequestIDLen {
			id = newRequestID()
		}

		w.Header().Set(requestIDHeader, id)
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), contextKeyRequestIDValue, id)))
	})
}

// maxRequestIDLen bounds how much header text can end up in a log record.
const maxRequestIDLen = 128

// newRequestID returns 32 hex characters from crypto/rand. A collision-free
// scheme is unnecessary; a stable, greppable id per request is.
func newRequestID() string {
	buf := make([]byte, requestIDBytes)
	// crypto/rand.Read has never returned an error since Go 1.24 made it
	// infallible, and there is nothing better to do with a request id than to
	// mint another one, so no error path is threaded through here.
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

// requestLogger writes exactly one structured record per request, after the
// response has been written, because the status and byte count are the fields
// an operator actually searches on.
//
// It logs URL.Path, never URL.RequestURI(): a token or a connection string
// arriving in a query string must not be copied into the log. The route pattern
// is logged alongside as the low-cardinality counterpart to the path, which
// carries device ids and other per-request values.
func requestLogger(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			// chi's wrapper records the status and byte count while passing
			// Flush and Hijack through untouched, which matters for anything
			// long-lived a later card adds on this router.
			rec := chimw.NewWrapResponseWriter(w, r.ProtoMajor)

			next.ServeHTTP(rec, r)

			// A handler that returns without writing anything is a 200 as far
			// as the client is concerned; say that rather than logging 0.
			status := rec.Status()
			if status == 0 {
				status = http.StatusOK
			}

			elapsed := time.Since(start)

			logger.Info("request",
				"method", r.Method,
				"path", r.URL.Path,
				"status", status,
				// Two renderings of one measurement, because they answer
				// different questions: duration reads in a log line a human is
				// scanning, duration_ms is the one a log store aggregates.
				// Computed once — a second time.Since would log a different
				// number from the one it is compared against. The bare slog
				// Duration value is not used because the JSON handler emits it
				// as an unscaled nanosecond integer, which reads as noise.
				"duration", elapsed.Round(time.Microsecond).String(),
				"duration_ms", float64(elapsed.Microseconds())/1000,
				"request_id", RequestIDFrom(r.Context()),
				"bytes", rec.BytesWritten(),
				// The resolved client address, not r.RemoteAddr: the two agree
				// only when no trusted proxy is configured, and the field has to
				// carry the one an abuse control is keyed on.
				//
				// The field KEEPS the name "remote" even though CONTEXT.md bans
				// "remote IP" as a TERM. It is a wire contract: two tests pin the
				// name (TestRequestLogIncludesRoutePatternAndBytes and
				// TestPairingClaimDoesNotAddRequestLogFields) and README.md
				// documents it, so renaming it would break every saved query
				// against the log for a word. The ban is on the prose and the
				// identifiers — nothing here is called remoteIP, remoteIPFrom or
				// remote_addr — and the field name is the one exception, stated
				// so a reader does not "fix" it.
				"remote", ClientIPFrom(r.Context()),
				"route", chi.RouteContext(r.Context()).RoutePattern(),
			)
		})
	}
}

// recoverer turns a handler panic into a 500 and a log record, keeping the
// process and the connection alive.
//
// It is lever's own rather than chi's middleware.Recoverer because chi's logs
// to stderr with an ANSI-coloured stack when no chi logger is installed, and
// lever's contract is that everything worth reading is one JSON record.
//
// http.ErrAbortHandler is re-panicked, not recovered: net/http wants to drop
// the connection in that case, and answering 500 would be a lie about a
// response that was deliberately abandoned.
func recoverer(logger *slog.Logger) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			//nolint:contextcheck // a recovered panic is the one moment the
			// request context may be dead; logging and answering happen with
			// no context dependency at all.
			defer func() {
				rvr := recover()
				if rvr == nil {
					return
				}
				// errors.Is rather than == so a wrapped ErrAbortHandler is
				// still recognised as "this response was deliberately
				// abandoned" and re-panicked rather than answered with a 500.
				if err, ok := rvr.(error); ok && errors.Is(err, http.ErrAbortHandler) {
					panic(rvr)
				}

				logger.Error("panic",
					"panic", fmt.Sprint(rvr),
					"stack", string(debug.Stack()),
					"method", r.Method,
					"path", r.URL.Path,
					"request_id", RequestIDFrom(r.Context()),
				)
				respondError(w, http.StatusInternalServerError, "internal error")
			}()

			next.ServeHTTP(w, r)
		})
	}
}
