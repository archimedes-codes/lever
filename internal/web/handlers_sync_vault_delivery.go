// Package web — the browser vault-unlock DELIVERY route: GET /sync/vault-key.
//
// This file is the third subject of the total-sync browser surface, cut out of
// handlers_sync.go in the same commit that grew it past AGENTS.md's ~600-line
// breakpoint. handlers_sync.go owns the metadata table and the ciphertext
// export; handlers_sync_vault_test.go owns what the page RENDERS about the
// derivation inputs; THIS file owns the one route that hands the owner's
// WRAPPED KEY to the human's own browser over a human session.
//
// WHY A ROUTE OF ITS OWN, AND WHY IT CANNOT REUSE /v1/sync/vault. Device
// credentials and human sessions are different proofs (R3), and the wrapped key
// is the one column sync_vault_keys holds that unlocks the user's corpus for
// anyone presenting a valid credential. GET /v1/sync/vault answers params,
// version, salt and has_vault_key and NEVER the key (0007 section 8) — that
// response is a device-facing metadata contract and this route must not widen
// it. Browser unlock needs the same row's wrapped_key bytes, delivered to the
// human who owns them, through the website's session middleware. The store's
// ReadWrappedVaultKey is the explicit key-leaving path Task 1 added for exactly
// this; the seam method web.SyncReader.WrappedVaultKeyFor is its web-side half.
//
// THE DELIVERY IS CIPHERTEXT, NOT PLAINTEXT, AND THAT IS THE WHOLE POINT. The
// wrapped key is sealed under a key derived in the browser from a password the
// server never sees (ADR 0007 Decision 10). The server cannot open it and does
// not try: the response carries base64 of the stored bytes and nothing a log
// line could read as plaintext. What the route adds to the trust boundary is
// DELIVERY TO THE RIGHT HUMAN, not decryption.
//
// THE RESPONSE SHAPE IS ONE JSON OBJECT ON SUCCESS AND FIXED HTML ON ERROR.
// The success body carries exactly wrapped_key and has_vault_key — the two
// fields the committed plan pins. Every error arm (nil collaborator, missing
// human, read or marshal failure) answers respondHTML's fixed minimal HTML
// message, the same shape the session middleware uses, and never a wrapped
// error's text. Cache-Control: no-store rides on every response through the
// route-scoped syncVaultKeyNoStoreMiddleware, mounted before the session
// middleware so it also covers the arms the middleware answers itself.
//
// NO SECRET REACHES A LOG LINE HERE. The audit record carries the human's id,
// the route and a BOOLEAN — identity and shape, nothing the key contains — and
// the 500 arm logs the error's TYPE through errLogSyncFailed rather than its
// text, for the reason handlers_sync.go's header gives: a driver error over
// sync_vault_keys can echo a bound parameter, and on this table the bound
// value IS the wrapped key. The response body is never logged either: it is
// the wrapped key itself.
//
// THE USER ID COMES FROM HumanFrom(r.Context()) ON EVERY ARM, never from a
// query parameter or a form field. There is no parameter on this route at all:
// the caller's own id is the only owner the seam is ever asked about.
package web

import (
	"encoding/json"
	"net/http"
)

// vaultKeyJSONContentType is the delivery route's SUCCESS content type. It is
// the THIRD non-HTML one this package writes, and it is used on ONE arm only:
// the 200 that carries the wrapped key.
//
// THE ERROR ARMS ANSWER HTML, NOT JSON. The route's fixed error responses are
// respondHTML's — the same minimal HTML the session middleware answers with —
// so a browser that follows the route's failure never receives a second wire
// format. JSON is the shape of the SUCCESS body (wrapped_key and has_vault_key)
// and of nothing else: the committed plan pins those two fields on success and
// fixed error responses, and does not require JSON errors. Keeping JSON only
// where the key travels also means a cache or a log line that caught an error
// arm sees a fixed HTML message, never a structure that looks like a delivery.
//
// IT IS SET EXPLICITLY AND BEFORE THE FIRST WRITE for the reason
// jsonlContentType gives: securityHeaders puts `X-Content-Type-Options:
// nosniff` on every response, so an untyped JSON body is sniff-blocked rather
// than offered. The body is a small fixed-shape object, marshalled BEFORE any
// header is set, so a marshal failure can still answer its fixed 500 rather
// than leaving a half-written 200.
const vaultKeyJSONContentType = "application/json; charset=utf-8"

// vaultKeyDeliveryResponse is the route's whole wire shape: the wrapped key and
// the existence question beside it.
//
// THE TWO FIELDS ARE DELIBERATE. wrapped_key is base64 of the stored bytes and
// is empty exactly when has_vault_key is false, so a browser can branch on the
// boolean without parsing an empty string; has_vault_key is the same fact the
// page's unlock control already renders, which keeps the page and this route
// telling one story. There is no salt, no kdf_params and no kdf_version field:
// those ride on the page the route is fetched from, and duplicating them here
// would be a second authority over the derivation inputs.
//
// THE FIELD NAMES ARE SNAKE_CASE because they are a WIRE FORMAT and not an HTML
// template's variable names — the same reason exportLine's tags are snake_case.
type vaultKeyDeliveryResponse struct {
	// WrappedKey is base64 of the wrapped recovery key, or "" when there is no
	// row. It is ciphertext the server cannot open and never logs.
	WrappedKey string `json:"wrapped_key"`
	// HasVaultKey reports whether sync_vault_keys holds a row for this human.
	HasVaultKey bool `json:"has_vault_key"`
}

// vaultKeyUnavailableMessage answers a nil SyncReader on the delivery route.
//
// IT IS syncUnavailableMessage's OWN constant rather than the shared one, and
// the reason is the route's own vocabulary: the error arms answer the fixed
// HTML messages (respondHTML), so this constant is a sentence in this route's
// words, not a shared constant borrowed across files. The sentence is the same
// fact — the deployment has no total-sync collaborator — in this route's words.
const vaultKeyUnavailableMessage = "vault key delivery is unavailable: lever cannot read your key right now"

// vaultKeyInternalMessage is the catch-all on a read or marshal failure, so a
// failed delivery does not read alike to the page's own 500.
const vaultKeyInternalMessage = "your vault key could not be delivered"

// syncVaultKeyNoStore is the cache directive on EVERY response this route can
// produce, success and error alike — including the responses the session
// middleware writes BEFORE the handler runs (the 401 redirect, the 503
// unavailable and the 500 misconfiguration).
//
// THE DIRECTIVE IS `no-store` AND NOT `no-cache`, and the difference is the
// point: no-cache permits a stored copy to be revalidated, and a revalidated
// copy of a wrapped key is a copy of a wrapped key sitting in a browser cache
// or a proxy's. no-store forbids storing the response at all, which is the only
// directive that keeps the key out of every cache between the browser and the
// server.
//
// THE HEADER IS NOT SET BY THE HANDLER. A handler-first statement cannot cover
// the arms the middleware answers before the handler is ever invoked, so the
// directive is set by syncVaultKeyNoStoreMiddleware, mounted on this route
// BEFORE RequireHumanSession in routes.go: chi's chain applies the middlewares
// in the order listed, first listed outermost, so the no-store header is on the
// response writer before the session middleware writes any status line. The
// handler keeps no statement of its own for it — the middleware is the one
// authority, and the route's tests assert the header on every arm, middleware's
// included.
const syncVaultKeyNoStore = "no-store"

// syncVaultKeyNoStoreMiddleware returns middleware that sets Cache-Control:
// no-store on every response that passes through it, whatever status line or
// body the next handler or middleware writes.
//
// IT IS MOUNTED ON GET /sync/vault-key BEFORE RequireHumanSession, in routes.go,
// and on NO OTHER route. The route delivers the one column sync_vault_keys holds
// that a valid credential could use, so a response carrying it — or answering
// for it — must never be stored by a browser cache or a proxy. The mount order
// is the whole point: chi's chain applies middlewares in the order listed, first
// listed outermost, so this middleware runs BEFORE the session middleware and its
// header is already on the response writer when RequireHumanSession answers its
// own 401 redirect, 503 unavailable or 500 misconfiguration. A handler-first
// statement cannot do this: those arms never reach the handler.
//
// THE SCOPE IS THE ROUTE AND THE ROUTE ONLY. The other sync routes and every
// page keep their own cache policy (the static assets answer public,
// max-age=300); this middleware is registered with r.With on the one delivery
// line and nowhere else.
func syncVaultKeyNoStoreMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", syncVaultKeyNoStore)
		next.ServeHTTP(w, r)
	})
}

// syncVaultKeyHandler answers GET /sync/vault-key with the signed-in human's
// wrapped recovery key, base64'd, and whether a row exists at all.
//
// THE ORDER IS handlers_mint.go's and handlers_sync.go's: the nil-collaborator
// 503 FIRST, before anything is read; then HumanFrom, whose 401 is the
// middleware's contract restated defensively; then the seam call; then the
// fixed error response. The body is MARSHALLED BEFORE ANY HEADER IS WRITTEN,
// renderPageResponse's marshal-first rule, so a marshal failure can still
// answer its fixed 500 rather than leaving a status line already sent.
//
// THE SUCCESS ARM IS JSON WITH EXACTLY wrapped_key AND has_vault_KEY; EVERY
// ERROR ARM IS respondHTML's FIXED HTML MESSAGE, the same shape the session
// middleware answers with. The committed plan pins the two JSON fields on
// success and fixed error responses, and does not require JSON errors — so
// JSON is retained only where the key travels. Cache-Control: no-store is set
// by syncVaultKeyNoStoreMiddleware before the session middleware runs; the
// handler does not set it, and every arm — including the middleware's own —
// carries it.
//
// IT IS A GET WITH NO CSRF MOUNT, AND THAT IS CORRECT FOR THE SAME REASON THE
// EXPORT IS: the route changes nothing server-side, so there is no state to
// forge a request against. It is read-only, it takes no parameter, and the
// owner is the session's human and nobody else's.
func syncVaultKeyHandler(cfg WebsiteConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// First statement after the routing: a deployment with no sync
		// collaborator must not spend a request's worth of work to answer 503.
		// Cache-Control: no-store is already on the response writer — the
		// route-scoped middleware set it before the session middleware ran.
		if cfg.Sync == nil {
			respondHTML(w, http.StatusServiceUnavailable, vaultKeyUnavailableMessage)
			return
		}

		// Defensive, mirroring syncHandler's branch: the route sits behind
		// RequireHumanSession, but a zero Human would ask about the empty user
		// id and answer a question about a user that does not exist.
		human, ok := HumanFrom(r.Context())
		if !ok {
			respondHTML(w, http.StatusUnauthorized, notSignedInMessage)
			return
		}

		// THE OWNER IS THE SESSION'S HUMAN AND NOBODY ELSE'S. There is no
		// query parameter on this route: the id the seam is asked about is
		// human.ID, taken from HumanFrom, and a request that tried to name
		// another owner would have no field to name one with.
		wrappedKey, found, err := cfg.Sync.WrappedVaultKeyFor(r.Context(), human.ID)
		if err != nil {
			// The class, not the text — see errLogSyncFailed: a driver error
			// over sync_vault_keys can carry the bound parameter, and on this
			// table the bound value IS the wrapped key.
			cfg.LoggerOr(defaultLogger).Error("web: read wrapped vault key failed",
				"error", errLogSyncFailed(err))
			respondHTML(w, http.StatusInternalServerError, vaultKeyInternalMessage)
			return
		}

		// THE BODY IS MARSHALLED IN FULL, BEFORE A SINGLE HEADER IS SET, so a
		// marshal failure answers its fixed 500 rather than a half-written 200.
		// Unreachable for these two fields — a string and a bool are always
		// representable — and handled rather than ignored because the response
		// is the key itself and a partial body would be a delivery that looks
		// complete.
		body, err := json.Marshal(vaultKeyDeliveryResponse{
			WrappedKey:  wrappedKey,
			HasVaultKey: found,
		})
		if err != nil {
			cfg.LoggerOr(defaultLogger).Error("web: build vault key delivery failed",
				"error", errLogSyncFailed(err))
			respondHTML(w, http.StatusInternalServerError, vaultKeyInternalMessage)
			return
		}

		// The audit record BEFORE the response, in the export's shape: fixed
		// vocabulary, and the human's id, the route and a BOOLEAN — identity
		// and shape, not content. The wrapped key itself is NEVER logged, in
		// either encoding, and neither is the response body.
		cfg.LoggerOr(defaultLogger).Info("vault key delivered to browser",
			"user_id", human.ID,
			"route", syncVaultKeyPath,
			"has_vault_key", found,
			"remote", r.RemoteAddr,
		)

		w.Header().Set("Content-Type", vaultKeyJSONContentType)
		w.WriteHeader(http.StatusOK)
		// The status line is already sent, so a failed write has no useful
		// response left to make; the client sees a short body and retries.
		_, _ = w.Write(body)
	}
}
