// Package server — GET /v1/control/targets: the presence relist.
//
// This file owns the relist's wire types, its handler and its ?limit= policy.
// The beat and release routes remain in handlers_control_presence.go; the relist
// is a separate read subject with its own owner-scoping and truncation rules.
// The production pin distribution guard is in control_tls_pin.go.
package server

import (
	"fmt"
	"net/http"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
)

// controlRecentTargetsMax is the most live leases one GET /v1/control/targets
// request may ask for. The default comes from the shared ?limit= parser.
const controlRecentTargetsMax = 1000

// controlTargetResponse is one live lease on the relist.
//
// It carries the fields a Controller can act on and nothing that could hold a
// payload. There is NO command counter here and none may be added: Task 3's
// registry holds STREAMS ONLY, and the outstanding-command bound is
// control_commands_bound.go's own per-controller count.
type controlTargetResponse struct {
	// ID is the devices.id of the Target.
	ID string `json:"id"`
	// Name is the device name as it stood at the Target's last beat, which is the
	// lag presence.Lease.Name documents.
	Name string `json:"name"`
	// ExpiresAt is when this lease stops being evidence, RFC 3339.
	ExpiresAt time.Time `json:"expires_at"`
	// Will is what the Target declared its disappearance means, as recorded
	// verbatim from the three-member vocabulary.
	Will string `json:"will"`
	// TLSSPKIPin is the optional versioned TLS pin, encoded by the same strict
	// codec the beat decoder uses. It is a digest, never a device bearer token.
	TLSSPKIPin string `json:"tls_spki_pin_sha256,omitempty"`
	// LANAddrs are the Target's LAN-direct host:port hints, as declared at its
	// last beat. Empty when the Target declared none, which is the normal case:
	// the LAN tier is an optimisation that may silently not happen.
	LANAddrs []string `json:"lan_addrs,omitempty"`
}

// controlTargetsResponse is the relist's body.
//
// IT IS AN ENVELOPE AND NOT A BARE ARRAY, unlike currentDeviceResponse above, and
// the difference is the limit. A bare array would answer a truncated list as though
// it were complete, which is the one failure a relist exists to avoid: a client that
// reads `[]` or a short list as "nothing is live" would drop a Target that is merely
// past the page. `truncated` says the list was cut, and `limit` echoes the bound it
// was cut at.
type controlTargetsResponse struct {
	// Targets is the caller's live leases, sorted by name — presence.Registry.Live
	// sorts, so the order is stable between reads rather than shuffled by Go's
	// randomised map iteration.
	Targets []controlTargetResponse `json:"targets"`
	// Limit is the bound this response was built under, echoed so a client that
	// asked for nothing knows what the default was.
	Limit int `json:"limit"`
	// Truncated reports whether there were more live leases than this response
	// carried. False means the list is complete.
	Truncated bool `json:"truncated"`
}

// handleControlTargets answers GET /v1/control/targets with the caller's live
// leases: the relist the stream does not replace.
//
// THE OWNER COMES FROM THE CONTEXT AND FROM NOTHING ELSE. There is no `user_id`
// query parameter, no path parameter and no ownership check to write, because
// presence.Registry.Live filters by owner in the registry itself — the same
// self-scoping construction the device self-management routes take, and the reason
// this route cannot enumerate another household's devices even by asking.
//
// "LIVE" MEAS "RECENT EVIDENCE", and the doc on presence.Registry.LiveFor is the
// half that matters here: a Target missing from this list is not one lever has
// proved gone. It is one with no evidence in the last presence lease TTL, which is
// LEVER_PRESENCE_TTL (ControlDeps.PresenceTTL, 45 s by default). A client
// that read absence as death would be guessing, which is what the lease exists to
// avoid.
func (s *Server) handleControlTargets(w http.ResponseWriter, r *http.Request) {
	if !s.deps.Control.controlReady() {
		respondError(w, http.StatusServiceUnavailable, controlUnavailableMessage)
		return
	}

	device, ok := auth.DeviceFrom(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, controlUnauthenticatedMessage)
		return
	}

	limit, err := controlTargetsLimit(r)
	if err != nil {
		respondError(w, http.StatusBadRequest, controlBadLimitMessage)
		return
	}

	// +1 READ, and it is how `truncated` is answered honestly: asking for one more
	// than the client is allowed to see turns "was there more?" into a count rather
	// than into a guess. The extra lease is never emitted.
	live, err := s.deps.Control.Presence.Live(r.Context(), device.UserID, time.Now())
	if err != nil {
		s.logger.Error("control: targets failed", "error", errLogControlFailed(err),
			"user_id", device.UserID)
		respondError(w, http.StatusInternalServerError, controlInternalMessage)
		return
	}

	truncated := len(live) > limit
	if truncated {
		live = live[:limit]
	}

	// A production pin must not be disclosed over an unauthenticated channel.
	// Refuse the relist when any visible lease carries a pin. Old leases without
	// a pin remain readable, and a plaintext caller can never receive a pin.
	if s.cfg.IsProd() && !s.controlPinDistributionSecure(r) {
		for _, lease := range live {
			if len(lease.TLSSPKIPin) != 0 {
				respondError(w, http.StatusBadRequest, controlTLSRequiredMessage)
				return
			}
		}
	}

	targets := make([]controlTargetResponse, 0, len(live))
	for _, lease := range live {
		wirePin, err := controlEncodeTLSSPKIPin(lease.TLSSPKIPin)
		if err != nil {
			s.logger.Error("control: targets pin encoding failed", "error", errLogControlFailed(err),
				"user_id", device.UserID)
			respondError(w, http.StatusInternalServerError, controlInternalMessage)
			return
		}
		targets = append(targets, controlTargetResponse{
			ID:         lease.DeviceID,
			Name:       lease.Name,
			ExpiresAt:  lease.ExpiresAt,
			Will:       lease.Will,
			TLSSPKIPin: wirePin,
			// THE SLICES ARE COPIED BY THE REGISTRY ON THE WAY OUT (Live already
			// defensive-copies them), so handing them to the response is safe: a
			// caller that mutated its own copies cannot reach registry state.
			LANAddrs: lease.LANAddrs,
		})
	}

	respondJSON(w, http.StatusOK, controlTargetsResponse{
		Targets:   targets,
		Limit:     limit,
		Truncated: truncated,
	})
}

// controlTargetsLimit reads the ?limit= query parameter through the SAME parser the audit
// route uses, and adds this route's ceiling and sign refusal on top.
//
// THE THREE RULES ARE controlLimitFromQuery'S AND NOT RE-STATED HERE, which is what makes
// "the two routes share them" a fact rather than a claim: absent is the default,
// non-positive is refused, and a value over a ceiling is clamped DOWN by the caller that
// owns the ceiling. This function is the last two of those, in this route's own shape.
//
// THE REFUSAL CARRIES NO TEXT, and that is the reason the shared parser is worth the
// call. controlLimitFromQuery answers (int, bool) with no error precisely so the offending
// value is never carried anywhere — its caller answers controlBadLimitMessage without
// seeing a parse error, because naming the caller's own query back at it is not
// information. controlTargetsLimit still returns (int, error) because handleControlTargets
// branches on the error, so the refusal is a fixed message built HERE, from the same
// constant the route answers with. The old inline body built
// `fmt.Errorf("... %d is not positive", parsed)` instead: a value no arm then read, since
// handleControlTargets drops the error and answers controlBadLimitMessage either way.
// ONE refusal for a bad query is what controlBadLimitMessage's own comment claims, and
// both routes now reach it through the one parser rather than one by convention.
//
// ABSENT IS THE DEFAULT AND NOT an error, on syncQueryParam's stated ground: an absent
// parameter is "whatever you think the default is", and a relist whose simplest form is a
// 400 would be a relist nobody scripts.
//
// A NEGATIVE value is refused rather than clamped, and the asymmetry with the over-cap case
// is the decision: over the ceiling is clamped DOWN to controlRecentTargetsMax, because
// asking for too much is harmless and refusing it would fail a working client; below zero is
// refused, because there is no reading of "give me -5 leases" that the caller would
// recognise as the one it meant.
//
// syncQueryParam is NOT reused. It answers (int64, error) with no ceiling and this route
// needs a default, a ceiling and a sign check; the copy is the same call the settings and
// sync pairs make of their own helpers, and what must not drift is the absent-is-the-default
// rule both follow.
func controlTargetsLimit(r *http.Request) (int, error) {
	parsed, ok := controlLimitFromQuery(r)
	if !ok {
		// Fixed text, and NOT the offending value: handleControlTargets answers
		// controlBadLimitMessage whatever this error says, so a value here would be
		// built to be thrown away.
		return 0, fmt.Errorf("server: control targets limit query: %s", controlBadLimitMessage)
	}
	if parsed > controlRecentTargetsMax {
		// Clamped DOWN, not refused: the client asked for more than lever will
		// answer and still gets a list. `truncated` is what tells it the list was
		// cut, so nothing is hidden by the clamp.
		return controlRecentTargetsMax, nil
	}
	return parsed, nil
}
