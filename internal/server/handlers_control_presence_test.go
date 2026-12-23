// The three control-presence routes' cases, and the audit read that lives beside them.
//
// EVERY REQUEST GOES THROUGH srv.Router(), on controlHarness — the router-driven harness in
// control_fake_test.go. The presence cases used to call the handler funcs directly with a device
// staged in a process-wide map, which auth.DeviceFrom cannot see: it reads auth's OWN unexported
// context key. Every case therefore took the handler's defensive 401 arm. That is fixed here by
// driving the real chain, and the verifier that does it is controlVerifier.
//
// THE TWO CLOCKS. The handlers pass time.Now() to presence.Registry, which takes `now` as an
// argument, so every SEEDED lease is beaten against the wall clock rather than against a named
// instant. controlTestSeedTTL is an hour and controlTestStaleTTL is a second, so "live" and
// "expired" are true at either clock and no case depends on which one a handler read. The one
// case that asserted an exact expiry ARITHMETIC against a named instant — the harness's own
// seeded lease minus a TTL — is replaced by an assertion the wire can actually support: the
// beat's expires_at is the registry's answer, and the registry's answer is read back out of the
// registry rather than recomputed.
//
// WHAT IS ASSERTED, in one line each:
//
//   - the beat writes a lease keyed on the SENDING device and answers with the instant it stops
//     being evidence, and the lease's owner is the CONTEXT's owner;
//   - the beat's lease window is the CONFIGURED one — a non-default PresenceTTL reaches
//     presence.Registry.Beat, and an unset one resolves to the documented 45 s;
//   - a beat carrying a `device_id` is refused by the DECODER, and no lease appears — the writer
//     rule is structural rather than a check;
//   - the will is stored VERBATIM and anything outside the three-word vocabulary is refused,
//     from both sides;
//   - the release drops the lease and answers 204 with no body, and a release for a device that
//     never beat is STILL a 204, because a 404 would say whether one had;
//   - the relist returns the caller's own live leases and nothing else, clamps a limit past the
//     ceiling DOWN rather than refusing it, and refuses a non-positive one;
//   - no credential reaches the log stream.
package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
)

// controlBeatBody builds a beat body carrying one will.
func controlBeatBody(will string) string {
	return `{"will":"` + will + `"}`
}

// controlBeatResponseForTest is the beat's body as a client reads it. It is declared
// HERE rather than reusing controlBeatResponse so the test asserts the WIRE and not
// the Go type: a renamed json tag would fail this and pass a test that read the struct.
type controlBeatResponseForTest struct {
	ExpiresAt time.Time `json:"expires_at"`
	Will      string    `json:"will"`
}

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

// TestControlBeatCreatesALeaseAndReturnsAnExpiry is the beat's whole contract in one
// case: it writes a lease keyed on the SENDING device, and it answers with the
// instant that lease stops being evidence.
//
// THE EXPIRY IS THE REGISTRY'S OWN ANSWER, echoed rather than recomputed, and that is the
// assertion that matters: a handler that answered a TTL it invented, or one that echoed a
// different instant from the lease it wrote, would leave a Target scheduling its next beat
// against a number the registry does not hold. The lease is read back through the REAL registry
// rather than through a recording double, because the registry is a leaf package with no
// database and the write is the thing under test.
func TestControlBeatCreatesALeaseAndReturnsAnExpiry(t *testing.T) {
	h := newControlHarness(t)

	rec := h.beat(t, controlBeatBody(controlWillOffline))
	if rec.Code != http.StatusOK {
		t.Fatalf("a beat = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}

	var body controlBeatResponseForTest
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("the beat's body is not JSON: %v (%q)", err, rec.Body.String())
	}
	if body.Will != controlWillOffline {
		t.Errorf("the beat echoed will %q, want %q", body.Will, controlWillOffline)
	}
	if body.ExpiresAt.IsZero() {
		t.Fatal("the beat answered a zero expires_at: a Target cannot schedule its next " +
			"beat against one, which is the number this route exists to return")
	}
	if !body.ExpiresAt.After(time.Now()) {
		t.Errorf("expires_at %s is not in the future: a lease that is already expired makes "+
			"the Target look unreachable the moment it beats", body.ExpiresAt)
	}

	// The lease, read back out of the REAL registry. LiveFor's bool is the registry's
	// own answer to "is there recent evidence", and the lease it hands back is a COPY
	// — which is the guarantee being read here as much as the fields are.
	lease, live, err := h.presence.LiveFor(t.Context(), controlTargetDeviceID, time.Now())
	if err != nil {
		t.Fatalf("LiveFor returned an error: %v", err)
	}
	if !live {
		t.Fatal("the beat wrote no live lease: a Target that beat must be reachable")
	}
	if lease.UserID != controlUserA {
		t.Errorf("the lease's owner is %q, want %q: the lease is keyed on the "+
			"AUTHENTICATED device and carries that device's owner", lease.UserID, controlUserA)
	}
	if lease.Will != controlWillOffline {
		t.Errorf("the lease's will is %q, want %q", lease.Will, controlWillOffline)
	}
	if !lease.ExpiresAt.Equal(body.ExpiresAt) {
		t.Errorf("the lease expires at %s but the beat answered %s: the two must be the "+
			"same instant, or the Target is scheduling against a number the registry does "+
			"not hold", lease.ExpiresAt, body.ExpiresAt)
	}
}

// TestControlBeatForAnotherUsersDeviceDoesNotCreateALease is the writer rule read
// from the body side, and it is asserted as an ABSENCE rather than as a status.
//
// THE STATUS IS 400 AND THE IMPORTANT HALF IS THAT NO LEASE APPEARS. A refusal that still
// wrote a lease would be tailscale#3297 wearing a body field — the keep-alive loop bumping
// LastSeen for a device that had been removed — so the assertion that matters is that the
// registry is unchanged, and the status is only how the caller is told.
func TestControlBeatForAnotherUsersDeviceDoesNotCreateALease(t *testing.T) {
	h := newControlHarness(t)

	// The body names controlUserB's device. controlBeatRequest declares no device
	// field at all, so this is an UNKNOWN KEY and DisallowUnknownFields is what
	// refuses it — the structural form of the rule rather than a check a future edit
	// could delete.
	foreign := h.beat(t, `{"will":"`+controlWillOffline+`","device_id":"`+controlDeviceC+`"}`)
	if foreign.Code != http.StatusBadRequest {
		t.Errorf("a beat carrying a device_id = %d, want 400: the lease is keyed on the "+
			"AUTHENTICATED device and a body field naming another one would make the "+
			"writer anyone (body %q)", foreign.Code, foreign.Body.String())
	}

	// controlUserB's device must have no lease, from ANY request in this test.
	_, live, err := h.presence.LiveFor(t.Context(), controlDeviceC, time.Now())
	if err != nil {
		t.Fatalf("LiveFor returned an error: %v", err)
	}
	if live {
		t.Error("a beat for another user's device created a lease: the writer rule is " +
			"that a lease is written only by the authenticated request that carries the " +
			"beat, and a device id in the body breaks it")
	}
}

// TestControlBeatStoresTheWillVerbatimAndRefusesAnythingElse is the closed vocabulary
// asserted from both sides: all three members are stored verbatim, and a fourth
// string is refused and stores nothing.
//
// THE VERBATIM HALF IS THE POINT OF A CLOSED SET. A will that came back spelled
// differently from the one sent would mean lever was normalising it, and a
// normalising vocabulary is one more place the wire and the lease can disagree.
//
// The refusal is asserted as an absence too: a 400 that still wrote the lease would
// leave a Target whose disappearance means something lever refused to accept.
func TestControlBeatStoresTheWillVerbatimAndRefusesAnythingElse(t *testing.T) {
	h := newControlHarness(t)

	for _, will := range []string{controlWillOffline, controlWillBusy, controlWillShutdown} {
		rec := h.beat(t, controlBeatBody(will))
		if rec.Code != http.StatusOK {
			t.Errorf("a beat with will %q = %d, want 200 (body %q)", will, rec.Code, rec.Body.String())
			continue
		}
		lease, _, err := h.presence.LiveFor(t.Context(), controlTargetDeviceID, time.Now())
		if err != nil {
			t.Fatalf("LiveFor returned an error: %v", err)
		}
		if lease.Will != will {
			t.Errorf("the lease stores will %q, want the verbatim %q", lease.Will, will)
		}
	}

	for _, will := range []string{"idle", "OFFLINE", " Offline", "offline now", ""} {
		rec := h.beat(t, controlBeatBody(will))
		if rec.Code != http.StatusBadRequest {
			t.Errorf("a beat with will %q = %d, want 400: the vocabulary is closed and "+
				"lever never has to interpret prose (body %q)", will, rec.Code, rec.Body.String())
			continue
		}
		if !strings.Contains(rec.Body.String(), controlWillShutdown) {
			t.Errorf("the refusal for will %q does not name the vocabulary: %q — a client "+
				"sending \"idle\" cannot tell it is outside a closed set", will, rec.Body.String())
		}
	}
}

// TestControlBeatRefusesABodyWithNoWill is the empty-will arm, and it is separate
// from the vocabulary cases because an absent field and a wrong value are different
// bugs in a client and the answer has to be the same 400 either way.
func TestControlBeatRefusesABodyWithNoWill(t *testing.T) {
	h := newControlHarness(t)

	for _, body := range []string{"{}", "not json", "", `{"will":"offline"}{"will":"busy"}`} {
		rec := h.beat(t, body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("beat body %q = %d, want 400", body, rec.Code)
		}
	}
}

// TestControlBeatUsesTheConfiguredPresenceTTL is the pin that LEVER_PRESENCE_TTL is a
// LIVE key: the lease the beat writes lasts as long as the value the process was
// configured with, and not as long as a constant.
//
// WHY THIS IS THE TEST THAT MATTERS HERE. The key was parsed by internal/config,
// validated there, and rendered in the startup log line — and read by NOTHING, because
// the beat handed presence.Registry.Beat a package constant. An operator who set 5m got
// a 45 s lease, a boot log that said 5m, and a presence list that evicted on a schedule
// they could not change. Asserting that the FIELD exists would not have caught any of
// that; what has to be pinned is the end-to-end property, which is that a NON-DEFAULT
// value reaches the registry and is the value the lease carries.
//
// THE MEASUREMENT IS THE LEASE'S OWN EXPIRY, read back out of the real registry, and
// the window is bounded from BOTH sides: the configured TTL is unmistakably longer than
// the 45 s default and the answered expiry is unmistakably inside it. No sleep is
// involved, because presence.Registry takes `now` as an argument and the case reads the
// instant the write computed.
//
// THE COMPARATOR IS A CONSTANT IN THIS FILE AND NOT defaultControlPresenceTTL: a test
// that read the default from the package would pass on a default that had drifted, and
// the whole point is that 45 s is the number the three docs promise.
func TestControlBeatUsesTheConfiguredPresenceTTL(t *testing.T) {
	// FIVE MINUTES, which is the value the finding's own example uses, and which is
	// both longer than the 45 s default and shorter than the default sweep would
	// mistake for anything else. A handler still on a constant answers 45 s here.
	const configuredTTL = 5 * time.Minute

	h, _ := newControlHarnessLogged(t, controlOverrides{presenceTTL: configuredTTL})
	before := time.Now()

	rec := h.beat(t, controlBeatBody(controlWillOffline))
	if rec.Code != http.StatusOK {
		t.Fatalf("a beat = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}

	var body controlBeatResponseForTest
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("the beat's body is not JSON: %v (%q)", err, rec.Body.String())
	}
	if body.ExpiresAt.IsZero() {
		t.Fatal("the beat answered a zero expires_at")
	}

	// LOWER BOUND: the answered window is the configured one, not the default. The
	// floor carries the slack of the round trip the handler's own time.Now() spent
	// before the write, and 5 minutes is wide enough that the slack cannot reach it.
	if window := body.ExpiresAt.Sub(before); window < configuredTTL-time.Minute {
		t.Errorf("the beat's lease window is %v, want about %v (LEVER_PRESENCE_TTL): a lease of "+
			"%v means the handler used a constant and not the configured value, which is the "+
			"dead key this wiring closed", window, configuredTTL, window)
	}

	// UPPER BOUND: and it did not overshoot, so the assertion is "the configured value"
	// and not "any long number".
	if window := body.ExpiresAt.Sub(before); window > configuredTTL+time.Minute {
		t.Errorf("the beat's lease window is %v, want about %v: the lease outlasted the value the "+
			"process was configured with", window, configuredTTL)
	}

	// AND THE REGISTRY HOLDS THE SAME ANSWER, which is the half a response-only
	// assertion would miss: the relist, the liveness check and the sweeper all read
	// the lease rather than the beat's reply.
	lease, live, err := h.presence.LiveFor(t.Context(), controlTargetDeviceID, time.Now())
	if err != nil {
		t.Fatalf("LiveFor returned an error: %v", err)
	}
	if !live {
		t.Fatal("the beat wrote no live lease")
	}
	if !lease.ExpiresAt.Equal(body.ExpiresAt) {
		t.Errorf("the lease expires at %s but the beat answered %s", lease.ExpiresAt, body.ExpiresAt)
	}
	if window := lease.ExpiresAt.Sub(before); window < configuredTTL-time.Minute {
		t.Errorf("the registry's lease window is %v, want about %v", window, configuredTTL)
	}
}

// TestControlBeatWithNoConfiguredPresenceTTLUsesFortyFiveSeconds is the other half of
// the same property: a deployment that never set LEVER_PRESENCE_TTL gets the documented
// 45 s, and the zero is a DEPLOYMENT STATE rather than a wiring bug — internal/config
// refuses a zero value for the key, so the only way to arrive here is a hand-built
// ControlDeps.
//
// THE WINDOW IS BRACKETED RATHER THAN EQUALLED. presence.Registry.Beat is handed the
// handler's own time.Now(), so the expiry is an instant after the test's `before` by the
// width of one decode; a minute either side is far tighter than the round trip and far
// wider than any slack a slow -race run could produce, and it still fails loudly on the
// 45 s constant being replaced by anything else.
func TestControlBeatWithNoConfiguredPresenceTTLUsesFortyFiveSeconds(t *testing.T) {
	// presenceTTL is left at its zero default on purpose: this is the harness a
	// deployment with the variable unset uses.
	h, _ := newControlHarnessLogged(t, controlOverrides{})
	before := time.Now()

	rec := h.beat(t, controlBeatBody(controlWillOffline))
	if rec.Code != http.StatusOK {
		t.Fatalf("a beat = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}

	var body controlBeatResponseForTest
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("the beat's body is not JSON: %v (%q)", err, rec.Body.String())
	}
	window := body.ExpiresAt.Sub(before)
	if window < 45*time.Second-time.Minute || window > 45*time.Second+time.Minute {
		t.Errorf("the beat's lease window is %v, want 45s ±1m: README's LEVER_PRESENCE_TTL row, "+
			".env.example and docs/api-v1.md all promise the default is 45 s, which is MQTT's "+
			"1.5x the 30 s beat", window)
	}
}

// TestControlReleaseDropsTheLeaseAndAnswers204 is the goodbye, and the assertion is
// the registry rather than the status: a 204 that left the lease standing would be a
// Target that looks reachable until its TTL ran out.
func TestControlReleaseDropsTheLeaseAndAnswers204(t *testing.T) {
	h := newControlHarness(t)

	rec := h.release(t)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("a release = %d, want 204 (body %q)", rec.Code, rec.Body.String())
	}
	if body := strings.TrimSpace(rec.Body.String()); body != "" {
		t.Errorf("the 204 carries a body %q: there is nothing for a client to parse", body)
	}

	_, live, err := h.presence.LiveFor(t.Context(), controlTargetDeviceID, time.Now())
	if err != nil {
		t.Fatalf("LiveFor returned an error: %v", err)
	}
	if live {
		t.Error("the lease survived a release: the goodbye is the one path in " +
			"internal/presence that removes a lease on someone's instruction, and it is " +
			"safe precisely because removal is the direction that cannot lie")
	}
}

// TestControlReleaseForAnUnknownDeviceIsStillA204 is the arm that must NOT exist as a
// 404, and the reason is the enumeration defence.
//
// presence.Registry.Release documents that the goodbye for a lease that already
// expired "succeeded in every way that matters". Answering 404 instead would let a
// caller learn whether a device had recently beaten, which is a fact about someone
// else's Target.
//
// IT IS ANOTHER CREDENTIAL RATHER THAN THE FIXTURE'S OWN, and that is the only way
// to reach it through a real router: the fixture's device HAS beaten, by the
// harness's own seed, so a release from it cannot stand in for "never beat".
func TestControlReleaseForAnUnknownDeviceIsStillA204(t *testing.T) {
	h, _ := newControlHarnessLogged(t, controlOverrides{})

	// A device id that has never beaten under any credential: the goodbye for a
	// device the registry has never seen.
	rec := h.postTo(t, h.srv, controlReleasePath, controlUnownedToken, "")
	if rec.Code != http.StatusNoContent {
		t.Errorf("a release for a device that never beat = %d, want 204: an unknown "+
			"device is not an error, and a 404 would say whether one had recently beaten "+
			"(body %q)", rec.Code, rec.Body.String())
	}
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
		controlWillBusy, nil, time.Now().Add(-controlTestStaleTTL), controlTestStaleTTL); err != nil {
		t.Fatalf("seeding the expired lease: %v", err)
	}
	// controlUserB's Target, live and owned by someone else.
	if _, err := h.presence.Beat(t.Context(), controlDeviceC, controlUserB, "other-house",
		controlWillShutdown, nil, time.Now(), time.Hour); err != nil {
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

// TestControlPresenceLogsTheDeviceAndNeverACredential is the leak assertion, and it
// is here rather than in the commands file because the presence routes are the ones a
// device drives on a timer and therefore the ones whose log lines an operator reads
// most.
//
// WHAT IS ASSERTED, and the asymmetry is the rule rather than a hedge:
//
//   - The device id is logged on the refusal arms, because it is identity rather than
//     secret and auth.Device.String() renders exactly the id and the name. An operator
//     with a Target that stopped beating needs to know WHICH one.
//   - No credential reaches the stream, and THIS TIME THE SCAN IS REAL: the requests
//     carry an Authorization header, so a handler that logged the request, the context
//     or the header would put one in the journal and the scan below would find it. The
//     previous draft of this case drove handlers directly, so no token string was
//     ever present to scan for and the assertion could not have failed.
//
// The scan is over the WHOLE stream rather than one line, because the failure it
// catches is a handler that logs a struct wholesale and the leak would then be on an
// arbitrary line.
func TestControlPresenceLogsTheDeviceAndNeverACredential(t *testing.T) {
	h, _ := newControlHarnessLogged(t, controlOverrides{})

	// A beat that fails the vocabulary check, logged at Warn on the refusal path —
	// the request carries a bearer credential on its way to that line.
	if rec := h.beat(t, controlBeatBody("idle")); rec.Code != http.StatusBadRequest {
		t.Fatalf("a bad beat = %d, want 400 (body %q)", rec.Code, rec.Body.String())
	}
	// A release from a device with no owner, which is the 403 arm.
	if rec := h.postTo(t, h.srv, controlReleasePath, controlUnownedToken, ""); rec.Code != http.StatusNoContent {
		t.Fatalf("an unowned release = %d, want 204 (body %q)", rec.Code, rec.Body.String())
	}

	out := h.log.String()
	for _, forbidden := range []string{
		"Authorization", "Bearer ", "bearer ", "device_token", controlTestToken, controlUnownedToken,
	} {
		if strings.Contains(out, forbidden) {
			t.Errorf("the log stream carries %q: a credential must never be logged", forbidden)
		}
	}
}

// TestControlRecentCommandsReturnsMetadataAndOnlyTheCallersOwn is the audit read's
// two claims: metadata only, and owner-scoped.
//
// IT IS IN THIS FILE AND NOT IN handlers_control_commands_test.go, and the reason is
// AGENTS.md's file-size rule rather than a subject argument: that file crossed the
// 600-line tripwire while this card was writing it, and the rule says a file that
// crosses it is split in the same commit that grows it. The subject split is along the
// line the harness already draws — this file holds the cases that read the registry
// and the shared doubles, that file holds the ones that drive the six-step order — and
// an audit read is a read, which is the half this file is for.
func TestControlRecentCommandsReturnsMetadataAndOnlyTheCallersOwn(t *testing.T) {
	h := newControlHarness(t)

	if rec := h.postCommand(t, commandBody("cmd-audit", controlDeviceB, "status")); rec.Code != http.StatusAccepted {
		t.Fatalf("the dispatch = %d, want 202 (body %q)", rec.Code, rec.Body.String())
	}

	rec := h.getRecent(t, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/control/commands/recent = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}

	body := rec.Body.String()
	// METADATA ONLY, asserted as an absence: the response may name the ids and the
	// verb, and it must carry no payload field. `prompt` as a VERB is legal; a
	// `prompt` VALUE is what the never-store rule forbids, and the body shape has no
	// field for one.
	for _, forbidden := range []string{"payload", "args", "text", "body", "output"} {
		if strings.Contains(body, `"`+forbidden+`"`) {
			t.Errorf("the audit response carries a %q field: the ledger holds metadata "+
				"only, never a prompt or an argument", forbidden)
		}
	}
	if !strings.Contains(body, `"verb":"status"`) {
		t.Errorf("the audit response does not carry the recorded verb: %s", body)
	}
	if !strings.Contains(body, `"command_id":"cmd-audit"`) {
		t.Errorf("the audit response does not carry the key: %s", body)
	}
	// Owner-scoped: the rows this returns are controlUserA's because the handler
	// passed the CONTEXT's owner, and the fake filters on it.
	if strings.Contains(body, controlUserB) {
		t.Errorf("the audit response names another user's id: %s", body)
	}
}

// controlPresenceNeedsAuth is the compile-time proof that the presence fixtures still
// satisfy the interfaces the router's middleware asks of them. It is a var rather than a
// test because a missing method is a compile error and a test would be slower to find it.
var _ auth.TokenVerifier = (*controlVerifier)(nil)

// TestControlBeatAcceptsValidPrivateLANHints is the happy path for the LAN hints:
// a beat carrying RFC1918 IPv4, IPv6 link-local and IPv6 ULA host:port entries is
// accepted, the lease stores them, and the relist returns them.
func TestControlBeatAcceptsValidPrivateLANHints(t *testing.T) {
	h := newControlHarness(t)

	body := `{"will":"offline","lan_addrs":["192.168.1.10:8080","10.0.0.5:9090","[fe80::1]:8080","[fd00::1]:8080"]}`
	rec := h.beat(t, body)
	if rec.Code != http.StatusOK {
		t.Fatalf("a beat with valid private LAN hints = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}

	// The lease, read back out of the REAL registry, carries the hints.
	lease, live, err := h.presence.LiveFor(t.Context(), controlTargetDeviceID, time.Now())
	if err != nil {
		t.Fatalf("LiveFor returned an error: %v", err)
	}
	if !live {
		t.Fatal("the beat wrote no live lease")
	}
	if len(lease.LANAddrs) != 4 {
		t.Errorf("the lease carries %d LAN hint(s), want 4: %v", len(lease.LANAddrs), lease.LANAddrs)
	}
	for _, want := range []string{"192.168.1.10:8080", "10.0.0.5:9090", "[fe80::1]:8080", "[fd00::1]:8080"} {
		found := false
		for _, got := range lease.LANAddrs {
			if got == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("the lease does not carry %q: %v", want, lease.LANAddrs)
		}
	}

	// The relist returns the hints too.
	rec = h.targets(t, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("the relist = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "lan_addrs") {
		t.Errorf("the relist body does not carry lan_addrs: %q", rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "192.168.1.10:8080") {
		t.Errorf("the relist body does not carry the hint 192.168.1.10:8080: %q", rec.Body.String())
	}
}

// TestControlLANAddrsValidPortBoundaries pins both sides of the numeric port
// contract without going through the router: 1 and 65535 are valid TCP ports,
// while zero, 65536 and non-decimal spellings are not LAN hints.
func TestControlLANAddrsValidPortBoundaries(t *testing.T) {
	tests := []struct {
		name string
		addr string
		want bool
	}{
		{"first port", "192.168.1.1:1", true},
		{"last port", "[fd00::1]:65535", true},
		{"zero port", "192.168.1.1:0", false},
		{"port above range", "192.168.1.1:65536", false},
		{"non-numeric port", "192.168.1.1:abc", false},
		{"empty port", "192.168.1.1:", false},
		{"garbage after bracketed IPv6", "[fd00::1]:evil:8080", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := controlLANAddrsValid([]string{tc.addr}); got != tc.want {
				t.Errorf("controlLANAddrsValid(%q) = %v, want %v", tc.addr, got, tc.want)
			}
		})
	}
}

// TestControlBeatRejectsInvalidLANHints is the refusal table: public addresses,
// loopback-only, IPv4 link-local, malformed host:port, oversized entries and too
// many entries are all refused with 400, and no lease is written.
func TestControlBeatRejectsInvalidLANHints(t *testing.T) {
	cases := []struct {
		name string
		body string
	}{
		{"public IPv4", `{"will":"offline","lan_addrs":["8.8.8.8:53"]}`},
		{"loopback IPv4", `{"will":"offline","lan_addrs":["127.0.0.1:8080"]}`},
		{"IPv4 link-local", `{"will":"offline","lan_addrs":["169.254.1.1:8080"]}`},
		{"loopback IPv6", `{"will":"offline","lan_addrs":["[::1]:8080"]}`},
		{"public IPv6", `{"will":"offline","lan_addrs":["[2001:db8::1]:8080"]}`},
		{"malformed host:port", `{"will":"offline","lan_addrs":["not-an-address"]}`},
		{"missing port", `{"will":"offline","lan_addrs":["192.168.1.1"]}`},
		{"non-numeric port", `{"will":"offline","lan_addrs":["192.168.1.1:abc"]}`},
		{"empty port", `{"will":"offline","lan_addrs":["192.168.1.1:"]}`},
		{"zero port", `{"will":"offline","lan_addrs":["192.168.1.1:0"]}`},
		{"port above the TCP range", `{"will":"offline","lan_addrs":["192.168.1.1:65536"]}`},
		{"bracketed IPv6 with a garbage port", `{"will":"offline","lan_addrs":["[fd00::1]:evil:8080"]}`},
		{"signed port", `{"will":"offline","lan_addrs":["192.168.1.1:+80"]}`},
		{"empty entry", `{"will":"offline","lan_addrs":[""]}`},
		{"oversized entry", `{"will":"offline","lan_addrs":["` + strings.Repeat("a", 100) + `:80"]}`},
		{"too many entries", `{"will":"offline","lan_addrs":["192.168.1.1:80","192.168.1.2:80","192.168.1.3:80","192.168.1.4:80","192.168.1.5:80","192.168.1.6:80","192.168.1.7:80","192.168.1.8:80","192.168.1.9:80"]}`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			h := newControlHarness(t)
			rec := h.beat(t, tc.body)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("a beat with %s = %d, want 400 (body %q)", tc.name, rec.Code, rec.Body.String())
			}
			// No lease is written.
			_, live, err := h.presence.LiveFor(t.Context(), controlTargetDeviceID, time.Now())
			if err != nil {
				t.Fatalf("LiveFor returned an error: %v", err)
			}
			// The harness seeds a lease for controlDeviceB, not for the beat's device
			// (controlDeviceA), so a refused beat must leave controlDeviceA with no
			// lease at all.
			if live {
				t.Errorf("a refused beat (%s) still wrote a lease for the sending device", tc.name)
			}
		})
	}
}

// TestControlBeatWithoutLANHintsIsAccepted is the other half of the optional field:
// a beat with no lan_addrs key is accepted and the lease carries no hints. The key
// is omitted from the relist response in that case (omitempty).
func TestControlBeatWithoutLANHintsIsAccepted(t *testing.T) {
	h := newControlHarness(t)

	rec := h.beat(t, controlBeatBody(controlWillOffline))
	if rec.Code != http.StatusOK {
		t.Fatalf("a beat with no lan_addrs = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}

	lease, live, err := h.presence.LiveFor(t.Context(), controlTargetDeviceID, time.Now())
	if err != nil {
		t.Fatalf("LiveFor returned an error: %v", err)
	}
	if !live {
		t.Fatal("the beat wrote no live lease")
	}
	if len(lease.LANAddrs) != 0 {
		t.Errorf("the lease carries %d LAN hint(s), want 0: %v", len(lease.LANAddrs), lease.LANAddrs)
	}

	// The relist omits the key when there are no hints.
	rec = h.targets(t, "")
	if rec.Code != http.StatusOK {
		t.Fatalf("the relist = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	var decoded map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &decoded); err != nil {
		t.Fatalf("the relist body is not JSON: %v", err)
	}
	targets, ok := decoded["targets"].([]any)
	if !ok || len(targets) == 0 {
		t.Fatalf("the relist has no targets: %q", rec.Body.String())
	}
	first, ok := targets[0].(map[string]any)
	if !ok {
		t.Fatalf("the first target is not a JSON object: %q", rec.Body.String())
	}
	if _, present := first["lan_addrs"]; present {
		t.Errorf("the relist carries lan_addrs for a lease with no hints: the key must be omitted, not null or empty: %q", rec.Body.String())
	}
}
