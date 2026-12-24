// Package server — GET /v1/control/targets relist cases.
//
// These tests mirror handlers_control_targets.go and drive the real router and
// presence registry. The beat/release cases remain in
// handlers_control_presence_test.go.
package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"
)

// controlTargetsForTest is the relist's body as a client reads it.
type controlTargetsForTest struct {
	Targets []struct {
		ID        string    `json:"id"`
		Name      string    `json:"name"`
		ExpiresAt time.Time `json:"expires_at"`
		Will      string    `json:"will"`
	} `json:"targets"`
	Limit     int  `json:"limit"`
	Truncated bool `json:"truncated"`
}

// TestControlTargetsReturnsOnlyLiveLeasesOwnedByTheCaller is the relist's whole
// contract: the caller's own live leases, and nothing else.
//
// THREE TARGETS ARE SEEDED AND ONLY ONE SHOULD COME BACK. controlDeviceB is
// controlUserA's and live (the harness beat it), controlDeviceLiveOwned is
// controlUserA's and beat with a one-second TTL — so it has EXPIRED by the instant
// the route reads — and controlDeviceC belongs to controlUserB. The expiry is driven
// by a VALUE rather than by sleeping, which is the reason presence.Registry takes
// `now` as an argument.
func TestControlTargetsReturnsOnlyLiveLeasesOwnedByTheCaller(t *testing.T) {
	h := newControlHarness(t)

	// controlUserA's second Target, beat with a TTL that has already elapsed by the
	// time the route reads the registry.
	if _, err := h.presence.Beat(t.Context(), controlDeviceLiveOwned, controlUserA, "stale-tablet",
		controlWillBusy, nil, nil, time.Now().Add(-controlTestStaleTTL), controlTestStaleTTL); err != nil {
		t.Fatalf("seeding the expired lease: %v", err)
	}
	// controlUserB's Target, live and owned by someone else.
	if _, err := h.presence.Beat(t.Context(), controlDeviceC, controlUserB, "other-house",
		controlWillShutdown, nil, nil, time.Now(), time.Hour); err != nil {
		t.Fatalf("seeding the other user's lease: %v", err)
	}

	rec := h.targets(t, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/control/targets = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}

	var body controlTargetsForTest
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("the targets body is not JSON: %v (%q)", err, rec.Body.String())
	}

	// The owner-scoping assertion, and it is an absence: another user's device must
	// not appear under any spelling.
	if strings.Contains(rec.Body.String(), controlDeviceC) {
		t.Errorf("the relist returned %q, which belongs to %q: the owner comes from the "+
			"context and from nothing else, so another household's Target cannot appear "+
			"(body %q)", controlDeviceC, controlUserB, rec.Body.String())
	}
	// The expiry assertion, as an absence too.
	if strings.Contains(rec.Body.String(), controlDeviceLiveOwned) {
		t.Errorf("the relist returned %q, whose lease expired before the read: a lease is "+
			"a claim about the future and an expired one is not evidence (body %q)",
			controlDeviceLiveOwned, rec.Body.String())
	}

	if len(body.Targets) != 1 {
		t.Fatalf("the relist returned %d target(s), want exactly 1 (the caller's own live "+
			"one): %s", len(body.Targets), rec.Body.String())
	}
	got := body.Targets[0]
	if got.ID != controlDeviceB {
		t.Errorf("the relist returned id %q, want %q", got.ID, controlDeviceB)
	}
	if got.Name != "studio-desktop" {
		t.Errorf("the relist returned name %q, want the name the lease carries", got.Name)
	}
	if got.Will != controlWillOffline {
		t.Errorf("the relist returned will %q, want %q as recorded verbatim", got.Will, controlWillOffline)
	}
	if !got.ExpiresAt.After(time.Now()) {
		t.Errorf("the relist returned an expiry of %s, which is in the past", got.ExpiresAt)
	}
	if body.Limit != controlDefaultLimit {
		t.Errorf("limit = %d, want the default %d echoed back", body.Limit, controlDefaultLimit)
	}
	if body.Truncated {
		t.Error("truncated = true for a one-target list: a client reading that would drop " +
			"a Target that is merely past the page")
	}
}

// TestControlTargetsIsTheRelistAndTheStreamIsAdditiveOverIt is ADR 0006 Decision 10's
// surviving argument asserted as a shape rather than as prose.
//
// THE CLAIM IS THAT THE LIST IS COMPLETE WHEN `truncated` IS FALSE, and that a limit
// past the number of live leases does not turn a full list into a partial one. A
// client that reconnects its stream, or one that simply wants everything, reads this
// route; if `truncated` could be wrong in either direction the relist would be worse
// than no relist, because the client would trust it.
func TestControlTargetsIsTheRelistAndTheStreamIsAdditiveOverIt(t *testing.T) {
	h := newControlHarness(t)

	rec := h.targets(t, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/control/targets = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	var body controlTargetsForTest
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("the targets body is not JSON: %v (%q)", err, rec.Body.String())
	}
	if body.Truncated {
		t.Errorf("truncated = true for a list of %d: every live lease the caller owns is "+
			"here, so nothing was cut", len(body.Targets))
	}

	// The ceiling is clamped DOWN rather than refused, and the response still says so
	// through `limit` rather than by failing a working client.
	clamped := h.targets(t, "?limit=1000000")
	if clamped.Code != http.StatusOK {
		t.Fatalf("a limit past the ceiling = %d, want 200 with the ceiling applied (body %q)",
			clamped.Code, clamped.Body.String())
	}
	var clampedBody controlTargetsForTest
	if err := json.Unmarshal(clamped.Body.Bytes(), &clampedBody); err != nil {
		t.Fatalf("the clamped targets body is not JSON: %v (%q)", err, clamped.Body.String())
	}
	if clampedBody.Limit != controlRecentTargetsMax {
		t.Errorf("limit = %d after clamping, want the ceiling %d", clampedBody.Limit, controlRecentTargetsMax)
	}
}

// TestControlTargetsRefusesANonPositiveLimit is the one query failure, and it is
// refused rather than clamped because there is no reading of "give me -5 leases" that
// the caller would recognise as the one it meant.
func TestControlTargetsRefusesANonPositiveLimit(t *testing.T) {
	h := newControlHarness(t)

	for _, query := range []string{"?limit=0", "?limit=-1", "?limit=many"} {
		rec := h.targets(t, query)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("%s = %d, want 400 (body %q)", query, rec.Code, rec.Body.String())
		}
	}
}
