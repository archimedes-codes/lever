// Package server — the total-sync RECORD handlers: push, keyset pull and
// manifest, and the body reading and bounds the three share.
//
// ONE SUBJECT PER FILE, on the settings handlers' pattern, and the split is the
// same one that file's sibling records: THIS file holds what a client sees —
// which status each failure earns, in what order the statements run, which
// bounds apply to which body — and sync_service.go holds the collaborator.
//
// THE RESPONSE BODIES ARE IN A SIBLING FILE TOO, and it is the one cut that
// leaves nothing behind: sync_records_wire.go holds the push's and the manifest's
// two response types, sync_pull_wire.go holds the pull's two, and this file keeps
// the MESSAGES the routes answer with and the HANDLERS that earn them. It crossed
// AGENTS.md's 600-line rule in the commit that gave the cursor its own floor and
// the push a record-count bound, and the rule is that a file crossed past it is
// split in the commit that grows it — the same commit that cut the pull's wire
// types out, so the seam was already visible and only half taken.
//
// THE VAULT KEY IS A SIBLING FILE, handlers_sync_vault.go, and it is a SUBJECT
// seam rather than a line count even though a line count prompted it: this file
// crossed AGENTS.md's 600-line rule when the vault route grew the salt and the
// KDF version, and the rule is that a file crossed past it is split in the commit
// that grows it. The two halves were already two subjects — the record routes
// move opaque ciphertext a device pulls, the vault route moves DERIVATION INPUTS
// a browser derives a key from, and the second one's secrecy story, its 400
// taxonomy and its "never return the key" contract are a different argument from
// the first's byte bounds. Each half now reads in one pass.
//
// sync_pull_clamps.go is a sibling for the same rule: the pull's two parameter
// clamps are the only place on these routes where a value is TRANSFORMED rather
// than measured, and that transformation is where the cursor-floor bug lived.
//
// THE DEGRADE ORDER IS THE TREE'S AND IT IS STATEMENT ORDERED, copied from
// handlePutSettings: nil collaborator FIRST, before any body is read → the
// defensive 401 → the unowned 403 → parse and validate the CALLER'S OWN INPUT →
// call the collaborator → fixed-message errors. A malformed body is parsed AFTER
// the credential is known, so lever never spends a parse on a request it was
// going to refuse; handlers_sync_vault.go follows the same order statement for
// statement.
//
// WHAT THIS SUBJECT DOES NOT DO, both settled rather than omitted:
//
//   - NO DECRYPT AND NO SEAL, anywhere in this file. The records are sealed
//     client-side (ADR 0007); the server holds and moves ciphertext. A
//     a settings-shaped cipher on this route would be a second key
//     story with no key to stand behind it, and sync_service.go's file header
//     is the doc-comment guard against the "helpfully" addition.
//
//   - NO PER-ROUTE NARROWING. The eight routes accept a device holding EITHER
//     lever:device or lever:sync — the two-member set each /v1/sync* key in
//     scope_resolver.go's routeScopes names — and nothing narrower. A
//     sync-only entry would 403 every device minted today, because
//     Device.Scope is ONE string nothing in the tree splits. The claim gained a
//     scope of its own on board card #39, so the member is mintable; declaring
//     it EXCLUSIVELY here is not, and is not what this card decided.
//
//   - NO PER-ROUTE DEADLINE and no audit record, for handlers_devices.go's two
//     stated reasons: LEVER_CLAIM_TIMEOUT exists for the one route an
//     unauthenticated client can reach, and claimRejected exists because an
//     attacker drives that route.
package server

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/store"
)

// The bounds the RECORD routes share, and they are CONSTANTS, not configuration,
// for maxSettingsBytes's stated reason: nothing branches on the values, so a knob
// would buy configurability for numbers no decision reads, at the cost of a
// LEVER_ variable's eight registration points.
//
// maxSyncVaultBodyBytes is NOT here: it bounds the vault route's body and lives in
// handlers_sync_vault.go beside the handler that reads it, which is the same rule
// this file's subject split follows.
const (
	// maxSyncPushBytes bounds one push request body: 4 MiB.
	//
	// THE DERIVATION, stated here in full rather than cross-referenced: an
	// earlier comment pointed at "the way maxSettingsBytes derives its own",
	// which was false — maxSettingsBytes gives a bare ratio with no derivation
	// (ADR 0010 records the correction, and this is the sentence that pointed
	// at a derivation that did not exist). The largest
	// measured record is 129,491 bytes (0007's header measurement), which seals
	// to ~172 kB (nonce + ciphertext + 16-byte GCM tag, per internal/sync's
	// blob layout) and base64's to ~230 kB. 4 MiB is ~32× the largest measured
	// SEALED record's wire form, so one push carries a few dozen large records
	// or ~1,700 typical ones (~2.3 kB sealed each). THE BOUND'S PURPOSE is the
	// one maxSettingsBytes states for its own: one device cannot make every
	// other device's first pull multi-megabyte — a push bigger than this
	// would be an unbounded write amplification on every paired machine.
	//
	// A RECORD-COUNT BOUND SITS BESIDE THIS ONE rather than replacing it, and
	// the reason is a UNIT the byte bound cannot reach: maxSyncPushBytes
	// measures a REQUEST, while what has to be bounded is how many STATEMENTS
	// one transaction runs — UpsertSyncRecords runs one QueryRow per record,
	// all of them inside the single transaction holding the user's counter
	// row lock, so 4 MiB of tiny records is thousands of round trips with
	// every other device of that user blocked behind the lock and not one of
	// those statements visible to this bound. maxSyncRecordsPerPush below is
	// that bound, and the two answer different questions rather than
	// disagreeing about one. (The PULL is still bounded by bytes and by bytes
	// alone — a read has no statement count to bound — which is the half of
	// the design's argument that survives.)
	maxSyncPushBytes = 4 << 20

	// maxSyncPullBytes is the largest limit_bytes a pull may ask for: 8 MiB.
	// Above the push bound deliberately — a pull re-reads what was pushed over
	// MANY pushes (each device pulls the whole corpus once), so its ceiling is
	// the corpus size rather than one request's.
	maxSyncPullBytes = 8 << 20

	// defaultSyncPullBytes is what limit_bytes absent means: 1 MiB, one
	// Firefox-SyncStorage-shaped page. The default is small on purpose: the
	// client controls how much it takes per round trip, and a large default
	// would make every first pull pay for a corpus most clients paged through.
	defaultSyncPullBytes = 1 << 20

	// maxSyncRecordIDLen is the longest record_id the wire accepts, in
	// characters. Archimedes' natural keys — (session_id, kind, message_key)
	// for a message, (session_id, seq) for a native message — are tens of
	// characters; 256 is the ceiling a hand-built client could plausibly need,
	// and past it the id is a bug or a flood against the primary key.
	maxSyncRecordIDLen = 256

	// maxSyncRecordsPerPush is the largest number of records one push may
	// carry: 4,096.
	//
	// WHY A COUNT BOUND EXISTS WHEN maxSyncPushBytes ALREADY BOUNDS THE BODY: the
	// two answer different questions. maxSyncPushBytes bounds what one REQUEST may
	// carry; this bounds how many STATEMENTS one TRANSACTION may run.
	// UpsertSyncRecords allocates once and then runs one QueryRow per record inside
	// a single transaction holding the user's sync_record_versions row lock for all
	// of them, so the byte bound does not bound the lock — 4 MiB of ~100-byte
	// records is ~40,000 sequential round trips with the tenant's counter locked
	// the whole time, and every other device of that user blocks behind it.
	//
	// THE DERIVATION, the way maxSyncPushBytes derives its own: against the
	// measured payload distribution (~2.3 kB typical sealed, per 0007's header
	// measurement) maxSyncPushBytes already caps a push at ~1,700 records, so 4,096
	// is ~2.4× the largest push the BYTE bound permits at typical size and is
	// unreachable for a corpus of typical records. What it bounds is the shape the
	// byte bound cannot see: a flood at or under the ~2.5 kB wire minimum (an empty
	// sealed blob), where 4 MiB fits ~40,000 of them. It is also a power of two and
	// 16× a full 256-record page, so no honest client batching by size meets it.
	//
	// OVER THE BOUND IS 400 AND NOT 413: the body is within maxSyncPushBytes, so
	// the request is not too large — it is too numerous, the same class as a record
	// id over maxSyncRecordIDLen. syncTooManyRecordsMessage names the field.
	maxSyncRecordsPerPush = 4096
)

// The sync routes' client-visible messages.
//
// Every one is a fixed literal here and NEVER a wrapped error's text, per
// respond.go's contract — and the reason it matters MORE on these routes than
// on the settings pair is in errLogSyncFailed below: a pgx error from a sync
// query can carry a row value, and the row value on this route is SEALED
// CIPHERTEXT (a record payload or a wrapped vault key).
const (
	// syncUnavailableMessage answers a nil Deps.Sync. It names the ONE
	// variable that makes it nil — there is no key to name, because this
	// collaborator needs no key: the absence of a second variable is the
	// absence of client-side crypto on this route.
	syncUnavailableMessage = "sync is unavailable: no database (LEVER_DATABASE_URL) is configured"
	// syncUnauthenticatedMessage answers a request that reached a handler
	// with no device in its context. DEFENSIVE and unreachable through the
	// router, exactly as the settings handlers' defensive 401 is:
	// RequireDeviceToken guarantees a device on every route in the group. The
	// branch earns its lines because a handler that proceeded with a zero
	// Device{} would sync the EMPTY user id — a query that returns nothing,
	// which would read as "you have no records" for a caller whose corpus
	// exists.
	syncUnauthenticatedMessage = "a device token is required"
	// syncUnownedMessage answers an authenticated device with no owner. 403
	// and not 404, on the settings handlers' unowned-device reasoning: the device is
	// authenticated and correctly scoped, and the resource does not exist FOR
	// THEM.
	syncUnownedMessage = "the device has no user, so it cannot sync records"
	// syncInternalMessage is the catch-all on all eight routes. The underlying
	// error is logged — by TYPE, never by text — and never sent.
	syncInternalMessage = "the sync records could not be read or written"
	// syncMalformedBodyMessage answers a body that is not the shape the route
	// declares. The client gets the fact, never the parse error's text:
	// encoding/json's syntax errors name a byte offset, and quoting one back is
	// a reason to echo the client's own payload into a response.
	syncMalformedBodyMessage = "the request body is not valid JSON in the shape this route accepts"
	// syncTooLargeMessage answers a body over maxSyncPushBytes. 413 is what
	// VS Code answers for the same condition, and the settings route beside
	// this one set the precedent.
	syncTooLargeMessage = "the request body is too large"
	// syncBadCursorMessage answers a cursor or limit_bytes that is not an
	// integer. The VALUE is never echoed: an out-of-RANGE value is clamped and
	// never reaches this message, so what arrives here is a syntax error in the
	// caller's own query string.
	syncBadCursorMessage = "cursor and limit_bytes must be integers"
	// syncTooManyRecordsMessage answers a push carrying more than
	// maxSyncRecordsPerPush records. Its own message rather than
	// syncMalformedBodyMessage's, for the reason the vault route's two field
	// messages are separate: the body is well-formed and within the byte bound, so
	// "not valid JSON in the shape this route accepts" would be FALSE — what is
	// wrong is the COUNT, and a client that has to split its push needs to be told
	// that rather than sent to re-read its JSON.
	syncTooManyRecordsMessage = "a push carries more records than one push may carry"
	// syncServiceFailedMsg is the fixed message of the 500 log line on all eight
	// routes. A constant rather than eight literals so the leak sweep's negative
	// control has one thing to look for.
	syncServiceFailedMsg = "sync: service call failed"
)

// The push-body failures readSyncPushBody reports that are not the caller's
// syntax error, on the settings handlers' trailing-data / not-an-object pattern.
//
// errNotSyncArray and errTrailingSyncData are UNEXPORTED and no caller branches
// on them: the handler answers one 400 for both, and they exist so the error a
// reader sees in a stack or a future log line says which of them it was.
//
// errTooManySyncRecords IS BRANCHED ON, and that is the difference: the push
// route's two 400s carry different fixed messages, so the count bound needs a
// sentinel in the AGENTS.md sense rather than a message a reader can only see in
// a stack. The status mapping above still branches on *http.MaxBytesError for the
// 413 and on this sentinel for the count.
var (
	// errNotSyncArray means the body parsed and was not a JSON array.
	errNotSyncArray = errors.New("the body is not a JSON array")
	// errTrailingSyncData means a second JSON value followed the first.
	errTrailingSyncData = errors.New("the body carries a second JSON value")
	// errTooManySyncRecords means the body parsed, was within maxSyncPushBytes
	// and carried more than maxSyncRecordsPerPush records.
	//
	// IT IS A SENTINEL BECAUSE THE HANDLER BRANCHES ON IT: this route's two 400s
	// carry different fixed messages.
	errTooManySyncRecords = errors.New("the push carries more records than one push may")
)

// errLogSyncFailed is the one thing between a store error and the log line on
// the 500 arm — the settings handlers' type-only error logger, copied rather
// than imported, and the copy is deliberate in both directions.
//
// It is unexported and package-local HERE because the two packages answer
// different leaks: internal/server's 500 arm would log a pgx error whose row
// value is a sealed record payload or a wrapped vault key, and internal/web holds
// the same helper for its own store failures. internal/web may NOT import
// internal/server at all, so the duplication of the HELPER is the architecture;
// what must not drift is its BEHAVIOUR — log the error's TYPE, never its text —
// and the settings leak sweep is the counterpart pin on this package's copy.
//
// store.go's redactURLErr is the in-tree precedent for scrubbing at the
// boundary. Its marker list would NOT catch a row value, which is why this is
// a type rather than another marker sweep.
func errLogSyncFailed(err error) error {
	return fmt.Errorf("sync: %T", err)
}

// handlePushSyncRecords answers POST /v1/sync/records.
//
// THE BODY IS A BOUNDED JSON ARRAY of {record_id, payload} where payload is
// base64 of the WHOLE blob — nonce included, because there is no separate
// nonce field on the wire (0007 section 10). The bound is maxSyncPushBytes
// with http.MaxBytesReader and *http.MaxBytesError recognition, the same
// technique and the same recognition maxSettingsBytes uses.
//
// The owner comes from auth.DeviceFrom(r.Context()), never from the body, so
// a body field named user_id changes nothing —
// TestAPushingDeviceCannotNameAnotherUsersRecords is the pin.
func (s *Server) handlePushSyncRecords(w http.ResponseWriter, r *http.Request) {
	// First statement, before any body is read: a deployment without a
	// database must not spend a request's worth of parsing to answer 503 —
	// handlePairingClaim's rule and TestNilSyncCollaboratorIs503's pin.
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

	records, err := readSyncPushBody(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			respondError(w, http.StatusRequestEntityTooLarge, syncTooLargeMessage)
			return
		}
		if errors.Is(err, errTooManySyncRecords) {
			// The body was within the byte bound and carried too MANY records.
			// 400 and its own message, not the malformed-body one: the JSON was
			// fine, and a client that has to split its push needs to be told
			// which of the two bounds it met.
			respondError(w, http.StatusBadRequest, syncTooManyRecordsMessage)
			return
		}
		respondError(w, http.StatusBadRequest, syncMalformedBodyMessage)
		return
	}

	out, err := s.deps.Sync.Push(r.Context(), device.UserID, records)
	if err != nil {
		// A store failure after authentication is 500, and NEVER a 401 —
		// handlePutSettings' comment states the rule. The log line carries the
		// error's TYPE, not its text: a pgx error can carry a row value, and
		// on this route the row value is sealed ciphertext.
		s.logger.Error(syncServiceFailedMsg, "error", errLogSyncFailed(err))
		respondError(w, http.StatusInternalServerError, syncInternalMessage)
		return
	}

	results := make([]syncRecordResult, 0, len(out))
	for _, record := range out {
		results = append(results, syncRecordResult{
			RecordID:  record.RecordID,
			Version:   record.Version,
			UpdatedAt: record.UpdatedAt,
		})
	}
	respondJSON(w, http.StatusOK, syncPushResponse{Records: results})
}

// handlePullSyncRecords answers GET /v1/sync/records?cursor=<int>&limit_bytes=<int>.
//
// THE PARAMETER RULES, and they are the plan's: cursor absent means 0 (the
// beginning), limit_bytes absent means defaultSyncPullBytes (1 MiB), and both are
// clamped — an OUT-OF-RANGE VALUE IS CLAMPED, NOT REFUSED, because the clamp is
// the server protecting the caller from its own arithmetic and a 400 would teach
// clients to pre-clamp wrongly. A value that is not an INTEGER AT ALL is a
// different fact and earns a 400: the server cannot clamp a typo.
//
// THE TWO RANGES DIFFER AT THE BOTTOM, deliberately: the cursor is clamped to
// [0, maxSyncPullBytes] because 0 is "from the beginning" and version 1 is
// reachable only from it, while limit_bytes is clamped to
// [1, maxSyncPullBytes] because a zero-byte page would stall a client's loop.
// clampSyncCursor and clampSyncLimitBytes each carry the argument. The pins are
// TestPullClampsAnOverLargeCursor and TestPullClampsAnOverLargeLimitBytes.
func (s *Server) handlePullSyncRecords(w http.ResponseWriter, r *http.Request) {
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

	cursor, err := syncQueryParam(r, "cursor", 0)
	if err != nil {
		respondError(w, http.StatusBadRequest, syncBadCursorMessage)
		return
	}
	limitBytes, err := syncQueryParam(r, "limit_bytes", defaultSyncPullBytes)
	if err != nil {
		respondError(w, http.StatusBadRequest, syncBadCursorMessage)
		return
	}
	// THE CLAMPS, applied AFTER the integer check: an out-of-range integer is
	// clamped, not refused. The two parameters take DIFFERENT FLOORS and the
	// difference is a correctness matter rather than a tuning one — see
	// clampSyncCursor for the whole argument.
	cursor = clampSyncCursor(cursor)
	limitBytes = clampSyncLimitBytes(limitBytes)

	records, nextCursor, truncated, err := s.deps.Sync.Pull(r.Context(), device.UserID, cursor, limitBytes)
	if err != nil {
		s.logger.Error(syncServiceFailedMsg, "error", errLogSyncFailed(err))
		respondError(w, http.StatusInternalServerError, syncInternalMessage)
		return
	}

	page := make([]syncPullRecord, 0, len(records))
	for _, record := range records {
		page = append(page, syncPullRecord{
			RecordID:  record.RecordID,
			Payload:   base64.StdEncoding.EncodeToString(record.Payload),
			Version:   record.Version,
			UpdatedAt: record.UpdatedAt,
		})
	}
	respondJSON(w, http.StatusOK, syncPullResponse{
		Records:    page,
		NextCursor: nextCursor,
		Truncated:  truncated,
	})
}

// handleSyncManifest answers GET /v1/sync/manifest with metadata only.
//
// THE RESPONSE CARRIES NO PAYLOAD and the guarantee is two-sided: the store's
// statement selects no payload column, and this handler's response type has
// no payload field — a payload could not reach a client even if a future
// store edit started selecting one. TestManifestNeverCarriesThePayload pins
// both halves from the response side.
//
// The manifest read is BOUNDED, and the truncation is REPORTED rather than
// hidden. The store's read carries at most store's maxSyncManifestRows rows and
// over-reads one row past the cap, so "the store held more" is a fact the query
// answered rather than a guess from a full page; this handler's job is to put
// that fact on the wire, because a client that reads total_size as the size of
// the whole corpus is otherwise wrong with no way to notice. The cap's
// derivation is in store_sync_manifest.go.
func (s *Server) handleSyncManifest(w http.ResponseWriter, r *http.Request) {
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

	rows, truncated, err := s.deps.Sync.Manifest(r.Context(), device.UserID)
	if err != nil {
		s.logger.Error(syncServiceFailedMsg, "error", errLogSyncFailed(err))
		respondError(w, http.StatusInternalServerError, syncInternalMessage)
		return
	}

	records := make([]syncManifestRecord, 0, len(rows))
	var total int64
	for _, row := range rows {
		records = append(records, syncManifestRecord{
			RecordID:  row.RecordID,
			Version:   row.Version,
			Size:      row.Size,
			UpdatedAt: row.UpdatedAt,
		})
		total += row.Size
	}
	respondJSON(w, http.StatusOK, syncManifestResponse{
		Records:   records,
		TotalSize: total,
		Truncated: truncated,
	})
}

// readSyncPushBody reads the bounded push body and returns the decoded
// records, each field validated against the caller's own input rules.
//
// THE VALIDATION IS THE CALLER'S OWN INPUT, per the degrade order: an empty
// record_id, one over maxSyncRecordIDLen, a payload that is not base64, or MORE
// THAN maxSyncRecordsPerPush records is a 400 with a fixed message, and the
// malformed body's bytes are never echoed.
//
// TWO BOUNDS, NOT ONE, and they are checked in the order their cost demands:
// maxSyncPushBytes is applied by the decoder as the body is read (so an
// oversized body never reaches memory), and maxSyncRecordsPerPush is checked
// against the decoded ARRAY'S LENGTH before a single record is decoded. The
// count bound is the one that protects the store: one record is one round trip
// inside one transaction holding the user's counter lock, so a body inside the
// byte bound can still be tens of thousands of statements. Both are applied HERE
// and not by a middleware, on maxSettingsBytes's argument that a bound on ONE
// request is a property of the route and not of the router.
//
// MaxBytesReader's w argument is deliberately nil. The type exists to tie
// the bound to the connection — on overflow it asks the ResponseWriter to
// close the connection, because a body cut mid-flight would otherwise be
// silently continued by the transport. handlePutSettings passes its w;
// this call passes nil because handlePushSyncRecords answers 413 with a
// BODY (syncTooLargeMessage, the settings precedent), and a w that closes
// the connection would make that body undeliverable. The bound itself is
// unchanged: the read still fails with *http.MaxBytesError at the same
// byte.
//
// The parameter is an io.ReadCloser and not an io.Reader because
// http.MaxBytesReader takes one: net/http owns r.Body and it is never closed
// here — handlePairingClaim's comment states the rule, and the transport has
// already closed it by the time a request finishes.
func readSyncPushBody(body io.ReadCloser) ([]store.SyncRecordIn, error) {
	decoded := json.NewDecoder(http.MaxBytesReader(nil, body, maxSyncPushBytes))
	var raw []struct {
		RecordID string `json:"record_id"`
		Payload  string `json:"payload"`
	}
	if err := decoded.Decode(&raw); err != nil {
		return nil, fmt.Errorf("server: decode sync push body: %w", err)
	}
	if decoded.More() {
		// Trailing data is refused rather than ignored, on
		// readSettingsObject's reasoning: a push is ONE array, and a client
		// that sent two has a bug worth a 400 rather than a silently
		// truncated push.
		return nil, fmt.Errorf("server: decode sync push body: %w", errTrailingSyncData)
	}
	if raw == nil {
		// A bare `null` decodes into a nil slice; a push is an ARRAY, and an
		// empty one is a no-op this route answers as a successful empty push
		// rather than a 400 — but `null` is not `[]` and is refused as the
		// shape error it is.
		return nil, fmt.Errorf("server: decode sync push body: %w", errNotSyncArray)
	}
	if len(raw) > maxSyncRecordsPerPush {
		// THE COUNT BOUND, checked BEFORE any record is decoded rather than
		// inside the loop: the loop is where a 40,000-record body would spend
		// 40,000 base64 decodes to arrive at an answer the array's own length
		// already gave. It is refused here rather than in the store because the
		// cost it prevents is the per-record round trips inside one
		// transaction, and a handler that let the body through would have
		// opened that transaction to refuse it.
		return nil, fmt.Errorf("server: sync push carries %d records, over the %d bound: %w",
			len(raw), maxSyncRecordsPerPush, errTooManySyncRecords)
	}

	records := make([]store.SyncRecordIn, 0, len(raw))
	for _, item := range raw {
		if item.RecordID == "" || len(item.RecordID) > maxSyncRecordIDLen {
			return nil, fmt.Errorf("server: sync record id %d characters, outside [1,%d]",
				len(item.RecordID), maxSyncRecordIDLen)
		}
		payload, err := base64.StdEncoding.DecodeString(item.Payload)
		if err != nil {
			return nil, fmt.Errorf("server: decode record payload: %w", err)
		}
		records = append(records, store.SyncRecordIn{RecordID: item.RecordID, Payload: payload})
	}
	return records, nil
}

// syncQueryParam reads one integer query parameter, returning def when the
// parameter is absent and an error when it is present but not an integer.
//
// ABSENT IS THE DEF and NOT an error, which is what makes cursor-absent
// "from the beginning" and limit_bytes-absent "the default page" two facts
// rather than two 400s. A value that parses but is OUT OF RANGE is not this
// function's problem — the caller clamps it; this function's only job is
// "integer or not".
func syncQueryParam(r *http.Request, name string, def int64) (int64, error) {
	value := strings.TrimSpace(r.URL.Query().Get(name))
	if value == "" {
		return def, nil
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		// The offending value is NOT named in the wrap's text beyond its
		// length: the message reaches a fixed 400 anyway, and the value is
		// the caller's own query string.
		return 0, fmt.Errorf("server: sync query param %s is not an integer", name)
	}
	return parsed, nil
}

// syncQueryParamPresent reads one integer query parameter like syncQueryParam
// but distinguishes an ABSENT parameter from a PRESENT-BUT-EMPTY one. An absent
// parameter returns def; a present parameter with no value (or one that is not
// an integer) returns an error.
//
// THE DISTINCTION IS THE POINT for after_ordinal: "?after_ordinal=" is a
// client that sent the cursor with no value — a bad cursor that must answer
// the route's fixed 400 — while "?after_ordinal" absent entirely is the
// beginning of the snapshot and defaults to 0. syncQueryParam cannot tell the
// two apart because r.URL.Query().Get returns "" for both; this variant reads
// the raw query values, where the key's presence is observable.
func syncQueryParamPresent(r *http.Request, name string, def int64) (int64, error) {
	values, present := r.URL.Query()[name]
	if !present {
		return def, nil
	}
	value := strings.TrimSpace(values[0])
	if value == "" {
		return 0, fmt.Errorf("server: sync query param %s is present but empty", name)
	}
	parsed, err := strconv.ParseInt(value, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("server: sync query param %s is not an integer", name)
	}
	return parsed, nil
}
