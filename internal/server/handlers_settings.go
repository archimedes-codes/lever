// Package server — the two settings handlers: one user's sealed document, read
// and written under a compare-and-swap whose validator is the document's version.
//
// TWO FILES, ONE SUBJECT, split where the two halves move for different reasons:
//
//   - settings_service.go holds the collaborator — SettingsService, its
//     constructor, Get, Put and the canonicalisation that happens inside Put —
//     plus the two header parsers (settingsIfMatch, ifNoneMatchIsCurrent), which
//     are the wire half of the same compare-and-swap.
//   - THIS file holds the two handlers, the degrade order, the two response
//     bodies, the client-visible messages and readSettingsObject.
//
// The collaborator's doc explains why Deps.Settings is a SettingsStore interface
// with one implementation, why that implementation is still a concrete struct over
// *store.PG + *settings.Service, and why Get and Put own the open/seal so a handler
// never holds a plaintext byte. This file's subject is what a client sees: which
// status each failure earns, in what order the statements run, and which header
// carries the validator.
//
// WHAT THIS SUBJECT DOES NOT DO, both settled rather than omitted:
//
//   - No per-route deadline and no audit record, for exactly the two reasons
//     handlers_devices.go's header gives: LEVER_CLAIM_TIMEOUT exists for the one route
//     an unauthenticated client can reach, and claimRejected exists because an attacker
//     drives that route.
//
//   - No plaintext byte on any type either file declares. See SettingsStore's doc
//     for why that is a placement decision rather than tidiness, and the leak sweep
//     in settings_log_test.go for how it is enforced.
package server

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/settings"
	"github.com/archimedes-codes/lever/internal/store"
)

// The two body failures readSettingsObject reports that are not the caller's
// syntax error, so the caller can name the requirement it violated rather than
// collapsing everything into one message.
//
// They are UNEXPORTED and no caller above this file branches on them: the handler
// answers one 400 for all three, and they exist so the error a reader sees in a
// stack or a future log line says which of the three it was. Nothing here needs a
// SENTINEL in the AGENTS.md sense — the status mapping above branches on
// *http.MaxBytesError and on nothing declared here.
var (
	// errNotAnObject means the body parsed and was not a JSON object.
	errNotAnObject = errors.New("the document is not a JSON object")
	// errTrailingSettingsData means a second JSON value followed the first.
	errTrailingSettingsData = errors.New("the body carries a second JSON value")
	// errIfMatchMissing means the header was absent, which the handler answers 428
	// and every other malformed value answers 400 — so the two have to arrive
	// distinguishably, and a sentinel is the only way to do that without a string
	// comparison.
	errIfMatchMissing = errors.New("If-Match is absent")
	// errIfMatchMalformed is every way a present If-Match can fail to be a strong
	// integer tag: a weak validator, a list, a negative version, or a value that
	// is not a number at all. One sentinel for all of them, because the handler
	// gives them one status and one message.
	errIfMatchMalformed = errors.New("If-Match is not a strong entity tag")
)

// maxSettingsBytes bounds one settings document. A CONSTANT, not a setting,
// for lastUsedThrottle's stated reason: nothing branches on the value, so a
// knob would buy configurability for a number no decision reads, at the cost
// of a LEVER_ variable's eight registration points. 256 KiB is ~129× the
// measured ~2 kB TOAST crossover (~128× on the rounded 2048-byte denominator;
// an earlier comment here said 24×, which no pair of figures in this tree
// yields either way — ADR 0010 records the correction), and the crossover
// itself is a measurement of synthetic data
// and not a requirement — the bound exists so one device cannot make every
// other device of that user read a multi-megabyte document.
const maxSettingsBytes = 256 << 10

// The settings routes' client-visible messages.
//
// Every one is a fixed literal here and NEVER a wrapped error's text, per
// respond.go's contract: a wrapped error can carry SQL, a file path, a host or a
// connection string, and these routes are reached by a client holding a
// credential. handlers_devices.go states the same rule for the two routes beside
// this one, and the reason a SETTINGS route needs the argument more than it does
// is in errLogSettingsFailed below: a driver error from a settings query can
// carry a ROW VALUE, and this document is the one value in lever that is a
// secret.
const (
	// settingsUnavailableMessage answers a nil Deps.Settings. It names BOTH
	// variables, because the collaborator is nil for one of two reasons and a
	// client that can tell them apart can fix its own deployment: "no database"
	// and "no master key" look identical from the outside and want opposite
	// actions.
	settingsUnavailableMessage = "settings sync is unavailable: no database " +
		"(LEVER_DATABASE_URL) or no LEVER_SETTINGS_MASTER_KEY is configured"
	// settingsUnauthenticatedMessage answers a request that reached a handler
	// with no device in its context.
	//
	// DEFENSIVE and unreachable through the router, exactly as
	// devicesUnauthenticatedMessage is: RequireDeviceToken guarantees a device
	// on every route in the group. The branch earns its two lines because a
	// handler that proceeded with a zero Device{} would read settings for the
	// EMPTY user id — a query that returns no row, which would answer 404 and
	// read as "you have never pushed" for a caller whose document exists.
	settingsUnauthenticatedMessage = "a device token is required"
	// settingsUnownedMessage answers an authenticated device with no owner.
	//
	// 403 and not 404: the device is authenticated and correctly scoped, but the
	// resource does not exist for this caller. Grounding confirmed NO protected
	// route has ever answered 403, so this arm has zero traffic today and its
	// test constructs the state deliberately.
	settingsUnownedMessage = "the device has no user, so it cannot sync settings"
	// settingsMissingMessage answers a GET for a user who has never pushed.
	//
	// It names the create-if-absent rule, because a client whose first
	// observation is this message needs to know what to do next and the answer
	// is one header away.
	settingsMissingMessage = "no settings document exists for this user yet: " +
		`push one with a PUT and If-Match "0" to create it`
	// settingsInternalMessage is the catch-all on both routes. The underlying
	// error is logged, never sent.
	settingsInternalMessage = "the settings document could not be read or written"
	// settingsStaleMessage answers the lost CAS. It is 412 rather than 409
	// because errorBody has one field and no code: 409 would ask a client to
	// distinguish conflicts it cannot name, and 412 carries the same fact in
	// the status alone — RFC 6585 §3's Precondition Failed is what a failed
	// If-Match means. The message says what to DO, because re-read-then-retry is
	// the only recovery and a client that does not know it will retry the same
	// write forever.
	settingsStaleMessage = "the document has moved on: re-read /v1/settings and " +
		"retry the push at the version it reports"
	// settingsMalformedMessage answers a body that is not a JSON object. The
	// client gets the fact, never the parse error's text: encoding/json's
	// syntax errors name a byte offset, and quoting one back is a reason to
	// echo the client's own payload into a response, which is not worth any
	// diagnostic it buys.
	settingsMalformedMessage = "the request body must be a JSON object"
	// settingsValidatorMissingMessage answers a PUT with no If-Match.
	//
	// 428 Precondition Required (RFC 6585 §3) exists for exactly this case, and
	// it is what makes the compare-and-swap non-optional: a PUT that could omit
	// its validator would be an unconditional write, and two devices would
	// silently overwrite each other.
	settingsValidatorMissingMessage = "a PUT to /v1/settings requires If-Match"
	// settingsValidatorMalformedMessage answers an If-Match that is not a strong
	// integer tag. A weak tag is refused by NAME here, because
	// RFC 9110 §12.3 gives a recipient of If-Match three ways to fail and
	// "ignore it" is the one that would disable the CAS.
	settingsValidatorMalformedMessage = "If-Match must be a single strong entity tag"
	// settingsTooLargeMessage answers a body over maxSettingsBytes.
	settingsTooLargeMessage = "the settings document is too large"
)

// settingsServiceFailedMsg is the fixed message of the 500 log line on BOTH
// routes. A constant rather than two literals so the leak sweep's negative
// control has one thing to look for, and so the two arms cannot drift into
// different wording.
const settingsServiceFailedMsg = "settings: service call failed"

// errLogSettingsFailed is the one thing between a store or cipher error and the
// log line on the 500 arm.
//
// WHY IT EXISTS AND WHY THE OBVIOUS REASONING DOES NOT TRANSFER.
// handlers_pairing.go logs the raw error on its store-failure arm, and that is
// safe: a DRIVER message carries a DSN fragment, and a DSN is a credential lever
// already agreed never to log — so there, logging it would be a leak too, but a
// leak of something that cannot be a settings document. That handler's own comment
// half-knows it: "a driver message can carry a DSN fragment or a row value".
//
// For a SETTINGS query the second half of that sentence is the dangerous one. A
// pgx error can carry a row value, and on this route the row value IS the sealed
// document; a future pgx error shape that echoed the bound parameter would put
// ciphertext in the journal. Ciphertext is not plaintext, so it is not the leak
// this file is most exposed to — but it is the one value in lever whose presence
// in a log line means the at-rest boundary was crossed for a read of the storage
// layer. No log line should be able to say that, and settings_log_test.go is what
// checks the outcome rather than trusting this function.
//
// So the boundary logs a FIXED message plus an error that carries neither value:
// the error's TYPE, which is what makes the record actionable (a *pgconn.PgError
// says "the database refused", a wrapped ErrSettingsConflict says the CAS lost, a
// settings.ErrUndecryptable says a key moved), and nothing of its text.
//
// WHAT THIS BUYS AND WHAT IT DOES NOT. It stops a row value reaching the log
// through an error's message. It does not stop the plaintext reaching the log by
// some other route — an unhandled panic's recoverer logs a stack and not a
// document, and internal/settings logs NOTHING at all (it holds no logger, which
// is why its package doc says the mitigation is unreachability rather than
// erasure) — and the sweep in settings_log_test.go is what checks the outcome
// rather than trusting this function.
//
// store.go's redactURLErr is the in-tree precedent for scrubbing at the boundary.
// Its marker list would NOT catch a row value, which is why this is a type rather
// than another marker sweep.
func errLogSettingsFailed(err error) error {
	return fmt.Errorf("settings: %T", err)
}

// settingsResponse is the body of a successful GET /v1/settings.
//
// NO plaintext field and NO etag field, and both absences are decisions: the
// document is the `settings` key and nothing else carries it, and the validator
// travels in the ETag HEADER, where RFC 9110 puts a validator rather than in a
// body a client has to know to look in. TestSettingsGetCarriesExactlyThreeKeys is
// the pin on the key set.
type settingsResponse struct {
	// Settings is the caller's document, opened. It is json.RawMessage rather
	// than any so the document is copied through untouched: decoding it into a
	// map and re-encoding it here would canonicalise a SECOND time, and the
	// handler's job is to render what the service opened.
	Settings json.RawMessage `json:"settings"`
	// Version is the document's version, which is also the ETag.
	Version int64 `json:"version"`
	// UpdatedAt is when the document was last written, RFC 3339.
	UpdatedAt time.Time `json:"updated_at"`
}

// settingsPutResponse is the body of a successful PUT: the version the row landed
// at, so a client can chain its next push without a second read. Same absence of
// an etag key and for the same reason; the header carries it on both routes.
type settingsPutResponse struct {
	// Version is the version the document is now at.
	Version int64 `json:"version"`
	// UpdatedAt is when the row was written, RFC 3339.
	UpdatedAt time.Time `json:"updated_at"`
}

// handleGetSettings answers GET /v1/settings with the caller's own document.
//
// The owner comes from auth.DeviceFrom(r.Context()), never from a path, a query
// parameter or a body field, so the route is self-scoped by construction and there
// is no ownership check to write. TestSettingsIsScopedToTheAuthenticatedDevice is
// the pin: it drives two devices of different owners and one query-string and body
// attempt to impersonate a third, and asserts every path reaches the store as the
// authenticated device's owner.
//
// THE DEGRADE ORDER IS THE TREE'S AND IT IS STATEMENT ORDERED: nil collaborator
// FIRST (a 503 for the two deployment facts, before any request work), then the
// defensive 401, then the unowned 403. 401 and 403-from-the-middleware never come
// from here — those are auth.RequireDeviceToken's answers — and a database failure
// after authentication is 500, never 401, which would blame the device for our
// outage.
func (s *Server) handleGetSettings(w http.ResponseWriter, r *http.Request) {
	// First statement, before anything else: the same rule
	// handleCurrentDevice states, and the reason is the same — a deployment
	// without a database or without a key must not spend a request's worth of
	// work to answer 503.
	if s.deps.Settings == nil {
		respondError(w, http.StatusServiceUnavailable, settingsUnavailableMessage)
		return
	}

	// The device the middleware authenticated. Defensive on a route in the group
	// (see settingsUnauthenticatedMessage), but a zero Device{} would read the
	// EMPTY user id and answer 404 for a document that exists.
	device, ok := auth.DeviceFrom(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, settingsUnauthenticatedMessage)
		return
	}

	// THE UNOWNED-DEVICE ARM. A device with no user has no document to read, and
	// the honest answer is 403 rather than 404: the caller is authenticated and
	// correctly scoped, and the resource does not exist FOR THEM. The empty user
	// id is never handed to the store, which is what keeps the 404 arm below from
	// meaning two different things.
	if device.UserID == "" {
		respondError(w, http.StatusForbidden, settingsUnownedMessage)
		return
	}

	doc, version, updatedAt, opened, err := s.deps.Settings.Get(r.Context(), device.UserID)
	switch {
	case err != nil:
		// Two failures arrive here and they are BOTH server-side.
		// settings.ErrUndecryptable is named first only because its doc insists
		// the handler must not report it as a client error; the status is the
		// same either way, because a row that cannot be opened is a key change or
		// a corrupt value and never anything the caller did.
		if errors.Is(err, settings.ErrUndecryptable) {
			s.logger.Error("settings: open document failed", "error", errLogSettingsFailed(err))
		} else {
			s.logger.Error(settingsServiceFailedMsg, "error", errLogSettingsFailed(err))
		}
		respondError(w, http.StatusInternalServerError, settingsInternalMessage)
		return
	case !opened:
		// No row: the user has never pushed. 404 rather than an empty 200,
		// because an empty document and a missing one are different states and a
		// client that cannot tell them apart cannot tell whether to push.
		respondError(w, http.StatusNotFound, settingsMissingMessage)
		return
	}

	// Cache-Control, and then the ETag, and BOTH before respondJSON: it writes
	// Content-Type and then calls WriteHeader, so anything set after it is
	// dropped and Go logs "superfluous WriteHeader call". respondRetryAfter's doc
	// records the rule.
	//
	// no-cache rather than a max-age, and on EVERY GET: a document whose validator
	// is the version is only useful if a client revalidates, so a shared cache
	// holding it would be a cache holding a stale document that answers 200 with a
	// version nothing can push against. VS Code sends the same directive on every
	// sync read for exactly this reason, and lever emits no Cache-Control today —
	// adding an ETag without saying anything about caching is a half-measure.
	w.Header().Set("Cache-Control", "no-cache")
	// STRONG and unquoted, deliberately, against the e2e fixture that accepts
	// both spellings: RFC 9110 §13.1.1 requires strong comparison for If-Match,
	// and an unquoted value cannot be mistaken for the weak-tag form. strconv
	// rather than fmt so the validator is exactly the version's decimal spelling
	// and nothing else.
	w.Header().Set("ETag", strconv.FormatInt(version, 10))

	// The conditional arm, and its ETag is set ABOVE rather than here:
	// respondJSON(w, http.StatusNotModified, nil) writes no Content-Type and no
	// body (RFC 9110 §8.6), so a validator set after that call would be dropped.
	//
	// ifNoneMatchIsCurrent and not a full RFC 9110 §13.2.2 matcher. A weak tag
	// compares on its opaque value, "*" means "any", and a list means "any of
	// these" — none of which a client that read this server's own strong tag can
	// produce, and a server that honoured "*" would be told to revalidate by a
	// proxy rather than by the device that holds the document. The consequence is
	// stated rather than hidden: an exotic If-None-Match is ignored, which
	// answers 200 with the current document. That is the safe direction to fail —
	// the alternative would be a 304 for a document the caller never saw.
	if ifNoneMatchIsCurrent(r, version) {
		respondJSON(w, http.StatusNotModified, nil)
		return
	}

	respondJSON(w, http.StatusOK, settingsResponse{
		Settings:  doc,
		Version:   version,
		UpdatedAt: updatedAt,
	})
}

// handlePutSettings answers PUT /v1/settings under a compare-and-swap whose
// validator is required.
//
// If-Match is REQUIRED and its absence is 428 (RFC 6585 §3, Precondition
// Required), which is the status that status exists for: a PUT that could omit
// its validator would be an unconditional write and two devices of one user would
// silently overwrite each other. "0" on a user with no row is the first push and
// creates the row at version 1.
//
// The statement order is the tree's: nil collaborator first, then the defensive
// 401 and the unowned 403, then the body. Reading the body before authenticating
// would let a caller make lever parse a payload it was going to refuse anyway.
func (s *Server) handlePutSettings(w http.ResponseWriter, r *http.Request) {
	if s.deps.Settings == nil {
		respondError(w, http.StatusServiceUnavailable, settingsUnavailableMessage)
		return
	}

	device, ok := auth.DeviceFrom(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, settingsUnauthenticatedMessage)
		return
	}

	if device.UserID == "" {
		respondError(w, http.StatusForbidden, settingsUnownedMessage)
		return
	}

	// The validator is read BEFORE the body, so a request that could not succeed
	// no matter what it carries is refused without reading it. Both of its
	// failures are 4xx against the caller's own header, and both messages are
	// fixed strings that name the header and never quote its contents.
	expectedVersion, err := settingsIfMatch(r.Header.Get("If-Match"))
	switch {
	case err == nil:
		// Carried on.
	case errors.Is(err, errIfMatchMissing):
		respondError(w, http.StatusPreconditionRequired, settingsValidatorMissingMessage)
		return
	default:
		respondError(w, http.StatusBadRequest, settingsValidatorMalformedMessage)
		return
	}

	// The body is bounded HERE and not by a middleware: maxSettingsBytes bounds
	// ONE settings document, which is a property of this route and not of the
	// router. Over the bound is 413, which is what VS Code answers for the same
	// condition, and *http.MaxBytesError is how the overflow is recognised — the
	// reader does not fail at the moment it overflows, it fails on the read that
	// crosses the bound, so there is no body to drain here and nothing to close
	// that the transport has not already closed.
	body := http.MaxBytesReader(w, r.Body, maxSettingsBytes)
	document, err := readSettingsObject(body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			respondError(w, http.StatusRequestEntityTooLarge, settingsTooLargeMessage)
			return
		}
		respondError(w, http.StatusBadRequest, settingsMalformedMessage)
		return
	}

	version, updatedAt, err := s.deps.Settings.Put(r.Context(), device.UserID, expectedVersion, document)
	switch {
	case err == nil:
		// The same two headers as the GET, and again BEFORE the body write. The
		// ETag on a 200 is what lets a client chain its next push without a second
		// read, and no-cache on a WRITE is what stops a shared cache holding a
		// document that the next GET will have moved past.
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("ETag", strconv.FormatInt(version, 10))
		respondJSON(w, http.StatusOK, settingsPutResponse{Version: version, UpdatedAt: updatedAt})
	case errors.Is(err, store.ErrSettingsConflict):
		// THE LOST CAS, and the reason the client got a 412 is that nothing was
		// written: the CAS's WHERE clause refuses the statement before it can
		// touch the row, so the stored document is byte-unchanged and a retry at
		// the version it re-reads will win. No log line here — a conflict is a
		// normal outcome of two devices editing one document, and an Error record
		// per lost race would train an operator to ignore that level.
		respondError(w, http.StatusPreconditionFailed, settingsStaleMessage)
	default:
		// Every other failure, which is a driver failure, a cancelled context or
		// an unconfigured cipher: all server-side, all 500, and never a 401.
		s.logger.Error(settingsServiceFailedMsg, "error", errLogSettingsFailed(err))
		respondError(w, http.StatusInternalServerError, settingsInternalMessage)
	}
}

// readSettingsObject reads one bounded body and returns it as a JSON object, or
// an error saying which of the three failures it was.
//
// THE OBJECT REQUIREMENT IS A CLIENT BUG GUARD AND NOT A SCHEMA. A settings
// document that is an array or a scalar is perfectly storable:
// user_settings.settings is jsonb, and jsonb stores a JSON string, an array or a
// number without complaint. So nothing below the HTTP layer would ever refuse one,
// such a document would round-trip forever, and the client that sent it would keep
// receiving the same thing it sent. Refusing at the boundary is the only layer
// that can, and the error text it gets names the requirement rather than echoing
// its payload.
//
// The document is returned as the raw bytes encoding/json produced, NOT as what
// the client sent: trailing whitespace and the difference between `1` and `1.0`
// are the client's, and the canonical form is what SettingsService.Put re-derives
// before it seals anyway.
func readSettingsObject(body io.Reader) (json.RawMessage, error) {
	decoded := json.NewDecoder(body)
	var document any
	if err := decoded.Decode(&document); err != nil {
		// io.EOF is what a Decode on an EMPTY body returns. It is not a syntax
		// error the caller can act on, but it is still a 400: there is no document
		// to store, and "empty body" is the most common way a client sends one.
		return nil, fmt.Errorf("settings: decode body: %w", err)
	}
	if decoded.More() {
		// Trailing data is refused rather than ignored: a decoder that stopped at
		// the first value would silently discard a second one, and a settings
		// document is ONE document — a client that sent two has a bug worth a 400
		// rather than a silently truncated push.
		return nil, fmt.Errorf("settings: decode body: %w", errTrailingSettingsData)
	}
	// THE OBJECT CHECK, on the decoded value rather than on the first byte. An
	// object is what a settings document is, and a []any or a float64 here is a
	// client bug no layer below would ever catch.
	if _, isObject := document.(map[string]any); !isObject {
		return nil, fmt.Errorf("settings: decode body: %w", errNotAnObject)
	}
	return json.Marshal(document)
}
