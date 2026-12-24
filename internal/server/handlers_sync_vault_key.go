// Package server — the device VAULT-KEY DELIVERY handler: GET /v1/sync/vault/key.
//
// WHY THIS FILE IS SEPARATE FROM handlers_sync_vault.go. That file owns the
// metadata GET and the write — the routes that must NEVER return the wrapped
// key. This one owns the route that DELIVERS it to the paired device, which is
// a different subject with a different secrecy story: the metadata route's
// contract is an absence, this route's contract is a controlled presence. The
// two files share the degrade order and the fixed messages (declared in
// handlers_sync.go) but not the response types.
//
// THE CACHE POLICY IS THE POINT OF THIS FILE. The route delivers the one column
// sync_vault_keys holds that a valid device credential can use, so every
// response it can produce — the 200 with the wrap, the miss, and every error
// arm including the ones the middleware answers before the handler runs — must
// carry Cache-Control: no-store. no-store forbids retaining the response at
// all; no-cache would permit a stored copy to be revalidated, and a revalidated
// copy of a wrapped key is a copy of a wrapped key sitting in a browser cache
// or a proxy's. The header is set by vaultKeyNoStoreMiddleware, mounted as the
// OUTERMOST middleware on the route's own group in routes.go — before the
// throttle and before requireDeviceToken — so it covers the throttle's 429 and
// the auth middleware's 401/403/503 arms as well as the handler's own. A
// handler-first statement cannot do this: those arms never reach the handler.
//
// NO KEY MATERIAL IS LOGGED. The 500 arm logs the error's TYPE through
// errLogSyncFailed, never its text — a pgx error over sync_vault_keys can echo
// a bound parameter, and on this table the bound value IS the wrapped key. The
// response body is never logged either: it is the wrapped key itself.
//
// THE OWNER COMES FROM THE DEVICE CONTEXT AND NOWHERE ELSE. The handler reads
// auth.DeviceFrom(r.Context()).UserID and passes it to the collaborator. There
// is no query parameter, no body field and no path parameter that could name a
// different owner — the route is a GET with no input at all.
package server

import (
	"encoding/base64"
	"net/http"

	"github.com/archimedes-codes/lever/internal/auth"
)

// syncVaultKeyNoStore is the cache directive on EVERY response this route can
// produce, success and error alike — including the responses the throttle and
// the device-token middleware write before the handler runs.
//
// THE DIRECTIVE IS `no-store` AND NOT `no-cache`, and the difference is the
// point: no-cache permits a stored copy to be revalidated, and a revalidated
// copy of a wrapped key is a copy of a wrapped key sitting in a cache or a
// proxy's. no-store forbids storing the response at all, which is the only
// directive that keeps the key out of every cache between the device and the
// server. This intentionally parallels internal/web's
// syncVaultKeyNoStoreMiddleware on the browser delivery route;
// internal/server cannot import internal/web, so the two packages each carry
// their own copy of the middleware — the behaviour must not drift.
const syncVaultKeyNoStore = "no-store"

// syncVaultKeyPath is the flat route pattern of the vault-key delivery leaf.
// It is declared here in PRODUCTION code (not in a test file) because the
// root-level path-scoped middleware vaultKeyPathNoStoreMiddleware compares
// r.URL.Path against it at request time — a test-only constant would be
// undefined in the production build.
const syncVaultKeyPath = "/v1/sync/vault/key"

// vaultKeyNoStoreMiddleware returns middleware that sets Cache-Control:
// no-store on every response that passes through it, whatever status line or
// body the next handler or middleware writes.
//
// IT IS MOUNTED ON GET /v1/sync/vault/key AS THE OUTERMOST middleware of the
// route's own group in routes.go — before chimw.ThrottleBacklog and before
// s.requireDeviceToken — and on NO OTHER route. The mount order is the whole
// point: chi's chain applies middlewares in the order listed, first listed
// outermost, so the header is on the response writer before the throttle answers
// its 429 and before requireDeviceToken answers its 401/403/503. A handler-first
// statement cannot do this: those arms never reach the handler.
//
// THE SCOPE IS THE ROUTE AND THE ROUTE ONLY. The sibling sync routes keep their
// own cache policy; mounting this with r.Use on the existing sync group would
// silently change what those routes promise, which is why the key-delivery route
// gets its own flat group rather than a line inside routeSync's existing one.
func vaultKeyNoStoreMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", syncVaultKeyNoStore)
		next.ServeHTTP(w, r)
	})
}

// vaultKeyPathNoStoreMiddleware is a PATH-SCOPED no-store middleware mounted at
// the ROOT of the router, before any route registration. It sets
// Cache-Control: no-store on EVERY response whose request path is exactly
// /v1/sync/vault/key, regardless of the HTTP method or whether the request
// matched a registered route.
//
// WHY THIS EXISTS AND WHY THE GROUP-LEVEL MIDDLEWARE IS NOT ENOUGH:
//
// The route's own group mounts vaultKeyNoStoreMiddleware as its outermost
// middleware (no-store → throttle → device auth → handler), which covers every
// response that flows through the group's chain: the handler's 200/500/503,
// the throttle's 429, and the auth middleware's 401/403/503. That chain is
// correct and load-bearing.
//
// BUT chi resolves the method NOT ALLOWED (405) and NOT FOUND (404) answers at
// the mux level, BEFORE any route-group middleware runs. A POST to
// /v1/sync/vault/key matches the path but no registered method, so chi answers
// 405 from methodNotAllowedHandler — which is wired as the mux's
// MethodNotAllowed handler and runs inside the ROOT middleware chain only, not
// inside any route group's chain. The same is true for a path that matches no
// route at all when the website is mounted: the fallback may answer 404 without
// the header.
//
// The approved contract says EVERY response from this path carries no-store —
// that is an absolute statement about the path, not about the route group. A
// group-level middleware cannot express it because chi never dispatches
// wrong-method or fallback requests through a group. The only place that can
// is the root chain, and the only way to scope it to this one path without
// touching sibling routes is a path check in a root-level middleware.
//
// This middleware therefore runs at the root, before buildMiddlewareChain and
// GetHead, and sets the header whenever r.URL.Path == syncVaultKeyPath. It does
// NOT alter any other path: every sibling route keeps its own cache policy.
// The group-level vaultKeyNoStoreMiddleware remains in place — it is the one
// that covers the throttle's 429 and the auth arms inside the group — and this
// root-level one is the backstop that makes the path-level contract absolute.
func vaultKeyPathNoStoreMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == syncVaultKeyPath {
			w.Header().Set("Cache-Control", syncVaultKeyNoStore)
		}
		next.ServeHTTP(w, r)
	})
}

// syncVaultKeyGetResponse is the body of a successful GET /v1/sync/vault/key,
// and it carries exactly FIVE keys: the wrapped key, the three derivation
// inputs and the existence flag. There is no omitempty anywhere, so the miss
// shape is stable — a miss answers the same five keys with every field
// zero-valued and has_vault_key false, never a 404 and never a partial body.
//
// THE FIVE KEYS ARE THE CONTRACT AND ARE PINNED BY COUNT, not by a fixed list:
// TestGetVaultKeyDeliversTheBundle decodes into map[string]json.RawMessage and
// asserts len == 5, so a sixth key cannot be added without failing it.
type syncVaultKeyGetResponse struct {
	// WrappedKey is base64 of the password-wrapped random vault key. It is
	// ciphertext the server cannot open and never logs; it is delivered to the
	// device that authenticates, which is the route's whole reason to exist.
	WrappedKey string `json:"wrapped_key"`
	// KDFParams is the stored `kdf_params` JSON verbatim: the PBKDF2 round count
	// and any future KDF's parameter set, carried as a string because the server
	// never parses it (0007 section 8).
	KDFParams string `json:"kdf_params"`
	// KDFVersion is which KDF generation produced the row: 1 is PBKDF2-HMAC-
	// SHA256. Read it before KDFParams to know whether the row is derivable.
	KDFVersion int16 `json:"kdf_version"`
	// KDFSalt is base64 of the per-user salt. NOT a secret — public by design
	// (0007 section 11) — and the device needs it beside the password to derive
	// the key the wrap used.
	KDFSalt string `json:"kdf_salt"`
	// HasVaultKey reports whether a wrapped-key row exists at all. false is the
	// state a first vault-key write arrives in, and it is not an error.
	HasVaultKey bool `json:"has_vault_key"`
}

// handleGetVaultKey answers GET /v1/sync/vault/key with the authenticated
// device owner's wrapped key and its KDF inputs: exactly five keys, base64 for
// the two byte fields, verbatim for the params and version.
//
// THE DEGRADE ORDER IS handlers_sync.go's, statement for statement: nil
// collaborator FIRST (503, before anything is read) → the defensive 401 → the
// unowned 403 → the collaborator call → fixed-message errors. The repetition is
// deliberate rather than an oversight to factor out: the order IS the security
// property on these routes.
//
// CACHE-CONTROL: no-store is NOT set here. It is set by
// vaultKeyNoStoreMiddleware, mounted outermost on the route's group, so the
// header is already on the response writer when the throttle or the auth
// middleware answers its own status. The handler keeps no statement of its own
// for it — the middleware is the one authority, and the route's tests assert
// the header on every arm, middleware's included.
func (s *Server) handleGetVaultKey(w http.ResponseWriter, r *http.Request) {
	if s.deps.Sync == nil {
		respondError(w, http.StatusServiceUnavailable, syncUnavailableMessage)
		return
	}

	device, ok := auth.DeviceFrom(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, syncUnauthenticatedMessage)
		return
	}

	if device.UserID == "" {
		respondError(w, http.StatusForbidden, syncUnownedMessage)
		return
	}

	bundle, found, err := s.deps.Sync.VaultKeyBundle(r.Context(), device.UserID)
	if err != nil {
		// The wrapped key is NOT named in the log or the response, and the
		// type-only log line is what keeps a pgx error shape that echoed the
		// bound parameter from putting recovery-key material in the journal.
		s.logger.Error(syncServiceFailedMsg, "error", errLogSyncFailed(err))
		respondError(w, http.StatusInternalServerError, syncInternalMessage)
		return
	}
	if !found {
		// The miss answers has_vault_key false and every other field
		// zero-valued, not a 404: there is no row to describe, and a 404 would
		// tell a caller something about the user's enrollment state that a 200
		// with a false already says. The fields are zeroed rather than carried
		// over, so a miss cannot answer with a stale key or a stale salt.
		respondJSON(w, http.StatusOK, syncVaultKeyGetResponse{HasVaultKey: false})
		return
	}
	respondJSON(w, http.StatusOK, syncVaultKeyGetResponse{
		WrappedKey:  base64.StdEncoding.EncodeToString(bundle.WrappedKey),
		KDFParams:   bundle.KDFParams,
		KDFVersion:  bundle.KDFVersion,
		KDFSalt:     base64.StdEncoding.EncodeToString(bundle.KDFSalt),
		HasVaultKey: true,
	})
}
