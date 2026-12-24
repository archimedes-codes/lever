// Package server — the two device self-management routes: read-your-own-row and retire-yourself.
//
// The two self-management routes: a device reads its own row, and it can retire
// itself.
//
// This file imports internal/auth for something other than a Deps type, and that
// is worth one sentence, because handlers_pairing.go's header argues at length
// AGAINST the import: there, a method call on s.deps.Pairing does not require
// naming the package that declares the type, so an import would be unused and a
// build error. Here there is no alternative. The device id is read out of the
// request context with auth.DeviceFrom, and a context value has exactly one way
// to be read — by calling the package that put it there. The import is one
// function call wide and carries no type this file does not need.
//
// WHAT THIS FILE DOES NOT DO, both settled rather than omitted:
//
//   - No per-route deadline. LEVER_CLAIM_TIMEOUT exists because the claim route
//     is the one an unauthenticated client can reach; these routes sit behind a
//     device token. ARCHITECTURE.md describes the per-route deadline shape for a
//     future card that wants one, and card tsk_8dbd90b1 owns query deadlines on
//     non-claim database paths. Do not pre-empt either.
//   - No audit record. claimRejected exists because an attacker drives the claim
//     route. A device revoking itself is not an attack, and the design settled
//     that audit lives in internal/server with no new package — but settled it
//     FOR THE CLAIM ROUTE. The service's own Debug log is the record here.
package server

import (
	"errors"
	"net/http"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
)

// The device routes' client-visible messages.
//
// Every one is a fixed literal here and NEVER a wrapped error's text, per
// respond.go's contract: a wrapped error can carry SQL, a file path, a host or a
// connection string, and these routes are reached by a client holding a
// credential, which is not a reason to send it our internals.
//
// THREE constants for two routes, because the two routes share one fact. There is
// no fourth: the 204 carries no message.
const (
	// devicesUnavailableMessage answers a nil Deps.Devices on the read and a nil
	// Deps.Pairing on the revoke. ONE constant for both is deliberate: it is the
	// same fact — no database is configured — reported by two handlers, and
	// auth.ErrStoreUnavailable's own doc names the 503-versus-501 distinction
	// that puts it here rather than anywhere else.
	devicesUnavailableMessage = "device management is unavailable: no database is configured"
	// devicesUnauthenticatedMessage answers a request that reached a handler with
	// no device in its context.
	//
	// It is DEFENSIVE and unreachable through the router: RequireDeviceToken
	// guarantees a device on every route in the group, and auth.DeviceFrom's doc
	// says so. The branch earns its two lines because a handler that silently
	// proceeded with a zero Device{} would query for the empty id and answer a
	// question about a device that does not exist.
	devicesUnauthenticatedMessage = "a device token is required"
	// devicesInternalMessage is the catch-all on both routes. The underlying error
	// is logged, never sent: a driver error can name a host, a constraint or a
	// statement.
	devicesInternalMessage = "the device could not be read"
)

// currentDeviceResponse is the body of a successful GET /v1/devices/current: a
// bare struct with no envelope, in the style of claimResponse.
//
// revoked_at is DELIBERATELY NOT HERE, and a future reader will ask where the
// column went. auth.CurrentDevice carries it, because the row type describes the
// column; this response does not, because a device that reached this route is
// authenticated and therefore not revoked — the store read filters
// revoked_at IS NULL — so the field would be a constant null on every successful
// response. A field that cannot carry information is worse than no field.
//
// The fields below are the ones the research found every precedent has and
// lever can actually supply. Adding a fifth means a precedent that has something
// lever does not, not a tidier response.
type currentDeviceResponse struct {
	// ID is the devices.id primary key of this device. It is IDENTITY, never a
	// credential — auth.Device.ID's own doc says it is safe to log beside Name —
	// and it is read from the AUTHENTICATING device's context value, in the same
	// place Name and OwnerID are read from, not from a second store query.
	ID string `json:"id"`
	// Name is the device's human-supplied label.
	Name string `json:"name"`
	// CreatedAt is when the device paired, RFC 3339.
	CreatedAt time.Time `json:"created_at"`
	// LastUsedAt is the most recent authenticated request, or null when the
	// device has never been seen since lever started recording it.
	//
	// It is a visibility signal only. Nothing in lever expires a device for an
	// old value, and a client must not read this field as an enforcement
	// deadline.
	LastUsedAt *time.Time `json:"last_used_at"`
	// OwnerID is the users.id of the human who owns this device, or "" when the
	// device is unowned. It is IDENTITY, never a credential — auth.Device.UserID's
	// own doc says it is safe to log beside ID and Name — and it is the AAD's user
	// half on the client, which is why a client that cannot read it cannot sync.
	//
	// It is read from the AUTHENTICATING device's context value, in the same place
	// Name is read from, not from a second store query: the value is already on
	// the device the middleware injected, so Devices::Current's signature stays
	// untouched and there is no second source of truth for who owns a device.
	OwnerID string `json:"owner_id"`
}

// handleCurrentDevice answers GET /v1/devices/current with the caller's own row.
//
// The device id comes from auth.DeviceFrom(r.Context()), never from the URL:
// there is no path parameter on this route and none may ever be added. That is
// what makes the route self-scoped by construction — there is nothing to
// authorise, no ownership check to write, and no 403 to emit.
//
// No error sentinel is branched on in the switch below. This card exports none,
// and errors.Is matches by IDENTITY, so a locally-declared sentinel with
// store-shaped text would never match a real store's value anyway
// (internal/store/store_errors.go says exactly this). The one sentinel that IS
// named is on the revoke handler, where it is the fact the 503 arm reports.
func (s *Server) handleCurrentDevice(w http.ResponseWriter, r *http.Request) {
	// First statement, before anything else: a deployment with no database must
	// not spend a request's worth of work to answer 503. The claim handler does
	// the same and for the same reason.
	if s.deps.Devices == nil {
		respondError(w, http.StatusServiceUnavailable, devicesUnavailableMessage)
		return
	}

	// The device the middleware authenticated, read out of the context. Defensive
	// on a route in the group (see devicesUnauthenticatedMessage), but a zero
	// Device{} would query for the empty id, so the branch stays.
	device, ok := auth.DeviceFrom(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, devicesUnauthenticatedMessage)
		return
	}

	current, err := s.deps.Devices.Current(r.Context(), device.ID)
	switch { //nolint:staticcheck // QF1002: the tagged-switch rewrite is the same program with a keyword, and is not taken here — see the note at the end of handleCurrentDevice.
	case err == nil:
		respondJSON(w, http.StatusOK, currentDeviceResponse{
			ID:         device.ID,
			Name:       current.Name,
			CreatedAt:  current.CreatedAt,
			LastUsedAt: current.LastUsedAt,
			// The owner comes from the context's device, NOT from the store row:
			// auth.Device.UserID is devices.user_id of the authenticating
			// device's own row, read in SQL by the verifier. Reading it here
			// keeps Devices::Current's four-value signature untouched — one
			// source of truth for ownership. An unowned device answers "".
			OwnerID: device.UserID,
		})
	default:
		// Driver failures, context cancellation, and anything a future store
		// sentinel might carry: a database failure is a server failure and is
		// never a 401, which would blame the device for our outage. The error is
		// logged and the client gets the fixed string.
		s.logger.Error("devices: current device failed", "error", err)
		respondError(w, http.StatusInternalServerError, devicesInternalMessage)
	}
}

// QF1002, and why it is silenced on the switch above rather than acted on.
//
// The rewrite it asks for — `switch err { case nil: … default: … }` — is the same
// program with a keyword, not a different one: a tagged switch on an error compares
// with ==, so `case nil` and `case err == nil` answer the same question, including
// for a typed nil inside an error interface, where both are false and both reach the
// 500 arm. It is not taken because this switch is not a chain of tests waiting to be
// tagged; it is a two-arm success-or-failure branch, and the rewrite would add no
// arm, shorten nothing, and move the assertion that matters (a database failure is
// never a 401) out of the comment that states it. Both statuses are pinned by
// internal/server/handlers_devices_test.go and cmd/lever/devices_e2e_test.go.

// revokeCurrentDevice answers DELETE /v1/devices/current by stamping the caller's
// own row revoked, and answers 204 with no message.
//
// The revoke itself is PairingService.RevokeDevice, the existing method, reached
// untouched: revocation already had one path and this route does not add a
// second. auth.DeviceReader deliberately has no revoke method for that reason.
//
// 204 rather than 200, because there is no payload: nothing in the response can
// carry a message, so no message constant is needed here and there is nothing for
// a client to parse. Passing nil to respondJSON is correct, and the body IS empty
// on the wire rather than empty by accident: respondJSON special-cases the two
// statuses RFC 9110 declares bodyless and writes no payload at all on them,
// while still setting this package's one Content-Type (respond.go).
//
// That was not always so. respondJSON used to marshal nil to "null" and write it,
// and net/http suppresses a 204's payload at the transport, so a real client saw
// an empty body while httptest.ResponseRecorder saw a four-byte "null" — the
// difference was invisible to a route test and the fix was found by measurement.
// Do NOT restore a body here: the status, the Content-Type and the absence of any
// message are all this handler owes, and the first two are now the function's
// guarantee rather than the stdlib's silence.
//
// Revoking yourself needs no special case. Verification is per-request, so the
// in-flight handler is unaffected by the stamp it writes, and the caller learns
// its token is dead from its next 401 — which is how RFC 7009 §2.1 describes a
// revocation endpoint's contract.
func (s *Server) revokeCurrentDevice(w http.ResponseWriter, r *http.Request) {
	if s.deps.Pairing == nil {
		respondError(w, http.StatusServiceUnavailable, devicesUnavailableMessage)
		return
	}

	// The same context read as the GET, for the same reason. A zero Device{} here
	// would ask the store to revoke a device with an empty id.
	device, ok := auth.DeviceFrom(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, devicesUnauthenticatedMessage)
		return
	}

	err := s.deps.Pairing.RevokeDevice(r.Context(), device.ID)
	switch {
	case err == nil:
		respondJSON(w, http.StatusNoContent, nil)
	case errors.Is(err, auth.ErrStoreUnavailable):
		// The one sentinel named on either route, and the one fact worth naming:
		// the deployment has no database, so there was never a revocation to
		// stamp. Same message as the read handler's 503, because it is the same
		// fact.
		respondError(w, http.StatusServiceUnavailable, devicesUnavailableMessage)
	default:
		// Everything else, which is a driver failure or a cancelled context.
		//
		// The zero-row case (errDeviceNotRevocable, in internal/store) is NOT
		// what lands here and cannot: it is unexported, it stays unexported, and
		// it is unreachable because the row was authenticated and active one
		// statement ago. Do NOT export it to give this branch something to match
		// on — unused would flag a name nobody branches on, and there is no
		// caller that could reach it.
		s.logger.Error("devices: revoke current device failed", "error", err)
		respondError(w, http.StatusInternalServerError, devicesInternalMessage)
	}
}
