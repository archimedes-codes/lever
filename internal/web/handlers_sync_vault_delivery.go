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

// vaultKeyJSONContentType is the delivery route's content type, and it is the
// THIRD non-HTML one this package writes.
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
// the reason is the response TYPE: this route answers JSON on its success arm
// and a fixed message on its error arms, and the 503 is one of those error
// arms. Reusing the HTML-rendered message constant here would read as one more
// reason the two files' vocabularies drifted. The sentence is the same fact —
// the deployment has no total-sync collaborator — in this route's words.
const vaultKeyUnavailableMessage = "vault key delivery is unavailable: lever cannot read your key right now"

// vaultKeyInternalMessage is the catch-all on a read or marshal failure, so a
// failed delivery does not read alike to the page's own 500.
const vaultKeyInternalMessage = "your vault key could not be delivered"

// syncVaultKeyNoStore is the cache directive on EVERY response this route
// writes, success and error alike.
//
// THE DIRECTIVE IS `no-store` AND NOT `no-cache`, and the difference is the
// point: no-cache permits a stored copy to be revalidated, and a revalidated
// copy of a wrapped key is a copy of a wrapped key sitting in a browser cache
// or a proxy's. no-store forbids storing the response at all, which is the only
// directive that keeps the key out of every cache between the browser and the
// server. The header is set as the handler's FIRST statement, before the nil
// check, so no arm — 503, 401, 500 or 200 — can answer without it.
const syncVaultKeyNoStore = "no-store"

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
// IT IS A GET WITH NO CSRF MOUNT, AND THAT IS CORRECT FOR THE SAME REASON THE
// EXPORT IS: the route changes nothing server-side, so there is no state to
// forge a request against. It is read-only, it takes no parameter, and the
// owner is the session's human and nobody else's.
func syncVaultKeyHandler(cfg WebsiteConfig) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// THE NO-STORE DIRECTIVE IS THE FIRST STATEMENT, before the nil check:
		// every arm of this route — 503, 401, 500 and 200 — carries it, and a
		// wrapped key that lands in a shared cache is a leak whichever status
		// line arrived with it.
		w.Header().Set("Cache-Control", syncVaultKeyNoStore)

		// First statement after the header: a deployment with no sync
		// collaborator must not spend a request's worth of work to answer 503.
		if cfg.Sync == nil {
			writeVaultKeyError(w, http.StatusServiceUnavailable, vaultKeyUnavailableMessage)
			return
		}

		// Defensive, mirroring syncHandler's branch: the route sits behind
		// RequireHumanSession, but a zero Human would ask about the empty user
		// id and answer a question about a user that does not exist.
		human, ok := HumanFrom(r.Context())
		if !ok {
			writeVaultKeyError(w, http.StatusUnauthorized, notSignedInMessage)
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
			writeVaultKeyError(w, http.StatusInternalServerError, vaultKeyInternalMessage)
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
			writeVaultKeyError(w, http.StatusInternalServerError, vaultKeyInternalMessage)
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

// writeVaultKeyError answers one of the delivery route's error arms with a
// fixed message and the route's own content type.
//
// THE CONTENT TYPE IS JSON RATHER THAN HTML ON PURPOSE, and the reason is the
// route's contract: a browser fetching the key expects one shape from this
// route, and an HTML error page from a JSON route is a different wire format
// arriving without anybody asking for it. The message is a fixed literal and
// never a wrapped error's text — a wrapped error can carry SQL, a row value or
// a connection string, and these responses go to a browser.
//
// Cache-Control was already set by the handler's first statement, so every
// error arm carries no-store along with the status.
func writeVaultKeyError(w http.ResponseWriter, status int, message string) {
	w.Header().Set("Content-Type", vaultKeyJSONContentType)
	w.WriteHeader(status)
	// The status line is already sent, so a failed write has no useful response
	// left to make; the client sees a short body and retries. The body is a
	// fixed literal rendered as JSON, never user input and never an error's
	// text.
	body, _ := json.Marshal(map[string]string{"error": message})
	_, _ = w.Write(body)
}
