// Package server — the atomic corpus SNAPSHOT handlers: POST /v1/sync/snapshots
// (create/replace) and GET /v1/sync/snapshots/{id}/records (one bounded keyset
// page).
//
// ONE SUBJECT PER FILE, on handlers_sync.go's and handlers_sync_vault_key.go's
// pattern: this file owns the snapshot routes' wire types, their degrade order
// and the status each failure earns. sync_service.go holds the collaborator;
// internal/store/store_sync_snapshots.go holds the transaction and the page
// read. The three halves change for different reasons, and the split is what
// keeps the snapshot's digest and pagination contract readable in one pass.
//
// WHY THE SNAPSHOT ROUTES EXIST. The existing pull pages are independent
// statements: a client replaying the corpus from cursor 0 reads a MOVING
// target, because every push between two page requests lands in the sequence
// underneath it. Replace — the confirmed, destructive local replacement of the
// synced corpus — cannot apply a partial or torn read. These two routes serve
// ONE consistent, sealed-corpus view: creation copies the owner's whole
// visible corpus into snapshot storage inside one pgx REPEATABLE READ
// transaction and commits before the response is written; the page route then
// serves bounded keyset pages from what was copied. A client-side cursor-0
// replay is explicitly rejected — this is the server-side answer to it.
//
// THE SNAPSHOT CONTAINS sync_records ONLY, NEVER sync_vault_keys. The server
// has no vault key and must not decrypt anything; the payloads on this route
// are the client's sealed blobs, moved opaque. No statement in this file and
// none in the store's snapshot subject names sync_vault_keys.
//
// THE DIGEST IS THE VALIDATION CONTRACT. Every page carries the same
// {snapshot_id, base_version, record_count, digest} metadata, computed by the
// store over the canonical ordinal-ordered stream — u32be(len(record_id)) ||
// record_id || u64be(len(payload)) || payload || i64be(version) ||
// u32be(len(canonical_timestamp)) || canonical_timestamp — and the client
// recomputes it over the exact timestamp strings it received. updated_at is
// rendered here as UTC RFC3339 with exactly six fractional digits and a Z
// suffix, the canonical form the digest is defined over, so no lossy timestamp
// parser is involved on either side.
//
// THE PAGE IS KEYSET, NEVER A SKIP-N READ. Filtering is strictly
// `ordinal > after_ordinal`, ordered by ordinal, with next_ordinal the last
// ordinal actually returned, used as the next exclusive cursor. A terminal
// empty page returns the input cursor and has_more=false; a nonterminal page
// returns at least one record and advances the cursor. The store bounds each
// page by rows (256) and payload bytes (8 MiB) with one row of over-fetch; a
// single record larger than the byte limit is still returned so progress is
// guaranteed.
//
// THE DEGRADE ORDER IS handlers_sync.go's, statement for statement: nil
// collaborator FIRST (503, before any input is read) → the defensive 401 → the
// unowned 403 → parse and validate the CALLER'S OWN input → the collaborator
// call → fixed-message errors. The 404 for an unknown, foreign or replaced
// snapshot is ONE answer: the store's owner predicate makes "not yours" and
// "not found" indistinguishable, so a page request can never enumerate another
// tenant's snapshots.
//
// CACHE-CONTROL: no-store is set on every response of both routes, including
// the arms the throttle and the auth middleware answer before the handler
// runs. The snapshot carries sealed corpus ciphertext, which is exactly the
// material a shared cache must never retain; the middleware is mounted
// outermost on each route's own flat group in routes.go, the same mount order
// vaultKeyNoStoreMiddleware uses on the key-delivery route. A PATH-SCOPED root
// backstop (snapshotPathNoStoreMiddleware, mounted in buildRouter beside
// vaultKeyPathNoStoreMiddleware) makes the contract absolute on the
// wrong-method 405 and fallback 404 answers chi resolves at the mux level
// before any route group's chain runs.
//
// NO PER-ROUTE NARROWING. Both routes accept a device holding EITHER
// lever:device or lever:sync — the two-member set each /v1/sync* key in
// scope_resolver.go's routeScopes names — and nothing narrower. A sync-only
// entry would 403 every device minted today, because Device.Scope is ONE
// string nothing in the tree splits.
package server

import (
	"encoding/base64"
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/store"
)

// The snapshot routes' fixed client-visible messages. Every one is a literal
// here and NEVER a wrapped error's text, per respond.go's contract — the same
// no-leak discipline handlers_sync.go's message block states: a store error on
// these routes can carry sealed corpus bytes, and the response and the log
// line must never echo one.
const (
	// syncSnapshotNotFoundMessage answers a page request for a snapshot id that
	// is unknown, belongs to another owner, or was replaced by a newer
	// snapshot. ONE message for all three cases, on the store's one-answer
	// rule: "not yours" and "not found" are indistinguishable, so the route
	// cannot be used to enumerate another tenant's snapshots. 404, not 403 —
	// the resource does not exist FOR THIS CALLER.
	syncSnapshotNotFoundMessage = "the sync snapshot was not found"
	// syncSnapshotBadCursorMessage answers an after_ordinal query parameter
	// that is not an integer, is negative, or is PRESENT BUT EMPTY. The VALUE
	// is never echoed; an out-of-range value is refused here rather than
	// clamped, because a negative cursor would page from the beginning
	// silently — the same class of client-arithmetic bug clampSyncCursor
	// exists to prevent on the pull. A present-but-empty parameter is the
	// same refusal: it was sent with no value, which is a bad cursor, not the
	// absent case (only a parameter the request does not carry defaults to 0).
	syncSnapshotBadCursorMessage = "after_ordinal must be a non-negative integer"
)

// syncSnapshotNoStore is the cache directive on EVERY response the snapshot
// routes can produce, success and error alike — including the responses the
// throttle and the device-token middleware write before the handler runs.
//
// THE DIRECTIVE IS `no-store`, on vaultKeyNoStoreMiddleware's reasoning: the
// snapshot page carries sealed corpus ciphertext, and no-cache would permit a
// stored copy to be revalidated — a revalidated copy of sealed corpus sitting
// in a browser cache or a proxy's. no-store forbids storing the response at
// all.
const syncSnapshotNoStore = "no-store"

// snapshotNoStoreMiddleware returns middleware that sets Cache-Control:
// no-store on every response that passes through it, whatever status line or
// body the next handler or middleware writes.
//
// IT IS MOUNTED ON EACH SNAPSHOT ROUTE'S OWN FLAT GROUP IN routes.go AS THE
// OUTERMOST middleware — before chimw.ThrottleBacklog and before
// s.requireDeviceToken — so the header is on the response writer before the
// throttle answers its 429 and before requireDeviceToken answers its
// 401/403/503. The mount order is the whole point, and it is
// vaultKeyNoStoreMiddleware's: a handler-first statement cannot cover the
// middleware's own arms, because those never reach the handler. Each route
// gets its own flat group rather than a line inside routeSync's existing one,
// so no sibling sync route inherits the header.
func snapshotNoStoreMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", syncSnapshotNoStore)
		next.ServeHTTP(w, r)
	})
}

// The snapshot route paths, declared in PRODUCTION code (not a test file)
// because the root-level path-scoped backstop snapshotPathNoStoreMiddleware
// compares r.URL.Path against them at request time — a test-only constant
// would be undefined in the production build. The collection path is the
// create route's; the member prefix covers the page route's {id} segment.
const (
	syncSnapshotsCollectionPath = "/v1/sync/snapshots"
	syncSnapshotsMemberPrefix   = "/v1/sync/snapshots/"
)

// snapshotPathNoStoreMiddleware is a PATH-SCOPED no-store backstop mounted at
// the ROOT of the router, before any route registration, on
// vaultKeyPathNoStoreMiddleware's pattern. It sets Cache-Control: no-store on
// EVERY response whose request path is the snapshot collection path or a
// snapshot member path, regardless of the HTTP method or whether the request
// matched a registered route.
//
// WHY THIS EXISTS AND WHY THE GROUP-LEVEL MIDDLEWARE IS NOT ENOUGH: the
// snapshot leaves' own flat groups mount snapshotNoStoreMiddleware outermost
// (no-store → throttle → device auth → handler), which covers every response
// that flows through a group's chain. But chi resolves wrong-method 405 and
// not-found 404 answers at the MUX level, BEFORE any route-group middleware
// runs. A GET to /v1/sync/snapshots (the collection path registered only for
// POST) matches the path but no registered method, so chi answers 405 from
// methodNotAllowedHandler inside the ROOT chain only — and a path under the
// member prefix that matches no route at all answers the fallback 404 the same
// way. Neither response ever passes through snapshotNoStoreMiddleware.
//
// The approved contract is that EVERY response from these paths carries
// no-store — an absolute statement about the path, not about the route group.
// The only place that can express it without touching sibling routes is a
// path check in a root-level middleware, exactly the shape
// vaultKeyPathNoStoreMiddleware uses for /v1/sync/vault/key. This backstop
// does NOT alter any other path: every sibling route keeps its own cache
// policy, and the group-level snapshotNoStoreMiddleware remains the one that
// covers the throttle's 429 and the auth arms inside the groups.
func snapshotPathNoStoreMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := r.URL.Path
		if path == syncSnapshotsCollectionPath || strings.HasPrefix(path, syncSnapshotsMemberPrefix) {
			w.Header().Set("Cache-Control", syncSnapshotNoStore)
		}
		next.ServeHTTP(w, r)
	})
}

// syncSnapshotCreateResponse is the body of a successful POST
// /v1/sync/snapshots, and it carries exactly FOUR keys: the opaque snapshot
// handle, the high-water boundary, the record count and the digest. There is
// no omitempty anywhere, so the shape is stable.
//
// THE FOUR KEYS ARE THE CONTRACT: the client uses snapshot_id as the only
// handle for the page route, base_version as the Replace cursor boundary,
// record_count and digest as the completeness checks it re-verifies over the
// paged records. A fifth key would be a contract change, and the key-set
// assertions in handlers_sync_snapshots_test.go pin the count.
type syncSnapshotCreateResponse struct {
	// SnapshotID is the server-generated opaque handle, hex encoded. It carries
	// no user-derived or record-derived information.
	SnapshotID string `json:"snapshot_id"`
	// BaseVersion is the counter value from the snapshot's consistent view —
	// the top of the last allocated version block, or 0 when no sequence row
	// exists. After a complete Replace the desktop advances its cursor to this
	// boundary, never past it.
	BaseVersion int64 `json:"base_version"`
	// RecordCount is the number of copied rows in the snapshot.
	RecordCount int64 `json:"record_count"`
	// Digest is the hex SHA-256 over the ordinal-ordered record stream, defined
	// identically in Go and Rust.
	Digest string `json:"digest"`
}

// syncSnapshotPageResponse is the body of a successful GET
// /v1/sync/snapshots/{id}/records, and it carries the metadata every page
// carries plus the page's records and cursor arithmetic: exactly SEVEN keys —
// snapshot_id, base_version, record_count, digest, records, next_ordinal and
// has_more. There is no omitempty anywhere, so the shape is stable on the
// terminal empty page too.
//
// THE SEVEN KEYS ARE THE CONTRACT and are pinned by count in
// handlers_sync_snapshots_test.go. records is an array (never null) of
// {ordinal, record_id, payload, version, updated_at}; next_ordinal is the last
// ordinal ACTUALLY RETURNED, and the client echoes it back as the next page's
// exclusive after_ordinal cursor; has_more comes from the store's over-fetch,
// not from a length comparison.
type syncSnapshotPageResponse struct {
	// SnapshotID echoes the snapshot handle the path named.
	SnapshotID string `json:"snapshot_id"`
	// BaseVersion is the snapshot's high-water boundary, identical on every
	// page.
	BaseVersion int64 `json:"base_version"`
	// RecordCount is the snapshot's total record count, identical on every
	// page.
	RecordCount int64 `json:"record_count"`
	// Digest is the snapshot's validation digest, identical on every page.
	Digest string `json:"digest"`
	// Records is the page's rows in ascending ordinal order. It is an ARRAY,
	// never null: a terminal empty page answers `"records":[]`.
	Records []syncSnapshotPageRecord `json:"records"`
	// NextOrdinal is the last ordinal ACTUALLY RETURNED, never past it; a
	// terminal empty page returns the input cursor.
	NextOrdinal int64 `json:"next_ordinal"`
	// HasMore reports whether records remain behind the cursor, from the
	// store's over-fetch row.
	HasMore bool `json:"has_more"`
}

// syncSnapshotPageRecord is one copied corpus row as the page route renders
// it: the ordinal, the client-chosen id, the WHOLE sealed blob base64-encoded
// (nonce included, 0007 section 10), the row's version and its canonical
// timestamp.
type syncSnapshotPageRecord struct {
	// Ordinal is the 1-based position in the snapshot's (version, record_id)
	// order. It is the page cursor: filtering is strictly ordinal >
	// after_ordinal.
	Ordinal int64 `json:"ordinal"`
	// RecordID is the client-chosen natural key.
	RecordID string `json:"record_id"`
	// Payload is base64 of the whole stored blob, nonce included. The server
	// never looks inside it.
	Payload string `json:"payload"`
	// Version is the row's version at copy time. It is OPAQUE and MAY SKIP.
	Version int64 `json:"version"`
	// UpdatedAt is the canonical UTC RFC3339 rendering with exactly six
	// fractional digits and a Z suffix — the exact string the digest is defined
	// over, so the client hashes the timestamp string it received with no
	// lossy parser involved.
	UpdatedAt string `json:"updated_at"`
}

// handleCreateSyncSnapshot answers POST /v1/sync/snapshots: it seals one
// consistent view of the authenticated owner's whole synced corpus and returns
// its validation metadata.
//
// THE BODY IS NOT READ. Creation takes no input at all — the owner comes from
// auth.DeviceFrom(r.Context()) and nowhere else, and there is no query
// parameter, body field or path parameter that could name a different owner or
// a different snapshot. A body sent with the request is ignored, which is the
// same shape as the vault-key GET: the route's contract is the credential, not
// a payload.
//
// THE COLLABORATOR CALL COMMITS BEFORE THE RESPONSE IS WRITTEN: the store's
// CreateSyncSnapshot runs the counter read and the record copy inside one pgx
// REPEATABLE READ transaction, replaces any prior snapshot and its records in
// the same transaction, and commits before returning. No transaction or pool
// connection remains open while this handler writes the response.
func (s *Server) handleCreateSyncSnapshot(w http.ResponseWriter, r *http.Request) {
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

	meta, err := s.deps.Sync.CreateSyncSnapshot(r.Context(), device.UserID)
	if err != nil {
		// A store failure after authentication is 500, and NEVER a 401 —
		// handlers_sync.go's rule. The log line carries the error's TYPE, not
		// its text: a pgx error can carry a row value, and on this route the
		// row value is sealed corpus ciphertext.
		s.logger.Error(syncServiceFailedMsg, "error", errLogSyncFailed(err))
		respondError(w, http.StatusInternalServerError, syncInternalMessage)
		return
	}

	respondJSON(w, http.StatusOK, syncSnapshotCreateResponse{
		SnapshotID:  meta.SnapshotID,
		BaseVersion: meta.BaseVersion,
		RecordCount: meta.RecordCount,
		Digest:      meta.Digest,
	})
}

// handleReadSyncSnapshotPage answers GET /v1/sync/snapshots/{id}/records, one
// bounded keyset page of a snapshot.
//
// THE INPUT IS THE PATH AND ONE QUERY PARAMETER, and both are the caller's own
// input, validated after the credential is known: the snapshot id comes from
// chi's {id} path parameter and after_ordinal from the query string. The owner
// comes from auth.DeviceFrom(r.Context()) and nowhere else — the store's owner
// predicate on every statement means a snapshot id naming another tenant
// answers the same 404 as an unknown one.
//
// after_ordinal ABSENT means 0 (the beginning of the snapshot). A value that
// is not an integer, that is negative, or that is PRESENT BUT EMPTY is a 400
// with a fixed message and the value never echoed: a negative cursor would
// page from the beginning silently, the same class of client-arithmetic bug
// clampSyncCursor prevents on the pull, and a present-but-empty parameter is
// the same slip in another spelling — the client sent the parameter with no
// value, which is a bad cursor, NOT the absent case. Only a parameter the
// request does not carry at all defaults to 0. There is no upper clamp — any
// non-negative integer is a valid exclusive cursor, and past the end it
// answers the terminal empty page.
//
// THE 404 IS ONE ANSWER for an unknown id, another owner's id and a replaced
// snapshot: the store's owner-and-snapshot predicate makes the three
// indistinguishable, so the route cannot be used to enumerate another
// tenant's snapshots. The desktop treats a 404 mid-download as a replaced
// snapshot: it discards its staging and retries only by creating a fresh
// snapshot, always before any local mutation.
func (s *Server) handleReadSyncSnapshotPage(w http.ResponseWriter, r *http.Request) {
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

	snapshotID := strings.TrimSpace(r.PathValue("id"))
	if snapshotID == "" {
		respondError(w, http.StatusNotFound, syncSnapshotNotFoundMessage)
		return
	}

	// after_ordinal is read with syncQueryParamPresent, which distinguishes an
	// ABSENT parameter (default 0) from a PRESENT-BUT-EMPTY one (a 400): the
	// empty spelling is a client arithmetic slip, not the beginning of the
	// snapshot. A negative or non-integer value is the same 400.
	afterOrdinal, err := syncQueryParamPresent(r, "after_ordinal", 0)
	if err != nil || afterOrdinal < 0 {
		respondError(w, http.StatusBadRequest, syncSnapshotBadCursorMessage)
		return
	}

	page, err := s.deps.Sync.ReadSyncSnapshotPage(r.Context(), device.UserID, snapshotID, afterOrdinal)
	if err != nil {
		if errors.Is(err, store.ErrSnapshotNotFound) {
			// ONE answer for unknown, foreign and replaced: the owner predicate
			// makes the three indistinguishable by design.
			respondError(w, http.StatusNotFound, syncSnapshotNotFoundMessage)
			return
		}
		// A store failure after authentication is 500, and NEVER a 401. The
		// log line carries the error's TYPE, not its text: the row value on
		// this route is sealed corpus ciphertext.
		s.logger.Error(syncServiceFailedMsg, "error", errLogSyncFailed(err))
		respondError(w, http.StatusInternalServerError, syncInternalMessage)
		return
	}

	records := make([]syncSnapshotPageRecord, 0, len(page.Records))
	for _, record := range page.Records {
		records = append(records, syncSnapshotPageRecord{
			Ordinal:   record.Ordinal,
			RecordID:  record.RecordID,
			Payload:   base64.StdEncoding.EncodeToString(record.Payload),
			Version:   record.Version,
			UpdatedAt: canonicalSnapshotTimestampWire(record.UpdatedAt),
		})
	}

	respondJSON(w, http.StatusOK, syncSnapshotPageResponse{
		SnapshotID:  page.Meta.SnapshotID,
		BaseVersion: page.Meta.BaseVersion,
		RecordCount: page.Meta.RecordCount,
		Digest:      page.Meta.Digest,
		Records:     records,
		NextOrdinal: page.NextOrdinal,
		HasMore:     page.HasMore,
	})
}

// canonicalSnapshotTimestampWire renders a timestamptz as the canonical wire
// form: UTC RFC3339 with exactly six fractional digits and a Z suffix. It is
// the same canonical form the store's digest is defined over, so the client
// hashes the exact timestamp string it received on the page — no lossy
// timestamp parser is involved on either side.
//
// THE LAYOUT IS DELIBERATE: the "Z" is a LITERAL character, not Go's "Z07:00"
// timezone token, and the value is converted to UTC first, so the output
// always ends in Z regardless of the row's original timezone. Six fractional
// digits are always printed, including trailing zeros. This mirrors the
// store's canonicalSnapshotTimestamp exactly — the two must never drift, and
// handlers_sync_snapshots_test.go pins both against the same table.
func canonicalSnapshotTimestampWire(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05.000000Z")
}
