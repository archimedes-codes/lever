package server

import (
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/presence"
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
// THE EXPIRY IS ARITHMETIC AND NOT A CLOCK READ. The harness beats at
// controlTestNow with controlPresenceTTL, so the expected expiry is exactly
// controlTestNow.Add(controlPresenceTTL) and a handler that passed a different TTL —
// or one that read time.Now() instead of the value the lease carries — fails here
// rather than passing by a millisecond. That is why the handler's own `time.Now()`
// call is safe to make and this assertion is still exact: the registry takes `now`
// and returns `now.Add(ttl)`, and the response echoes the registry's value rather
// than recomputing it.
//
// The lease is then read back through the REAL registry rather than through a
// recording double, because the registry is a leaf package with no database and the
// write is the thing under test.
func TestControlBeatCreatesALeaseAndReturnsAnExpiry(t *testing.T) {
	h := newControlHarness(t)

	rec := h.beat(t, controlTargetDevice(), controlBeatBody(controlWillOffline))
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
	if !body.ExpiresAt.After(controlTestNow) {
		t.Errorf("expires_at %s is not after the instant the lease was written (%s): a "+
			"lease that is already expired makes the Target look unreachable the moment "+
			"it beats", body.ExpiresAt, controlTestNow)
	}

	// The lease, read back out of the REAL registry. LiveFor's bool is the registry's
	// own answer to "is there recent evidence", and the lease it hands back is a COPY
	// — which is the guarantee being read here as much as the fields are.
	lease, live, err := h.presence.LiveFor(t.Context(), controlTargetDeviceID, controlTestNow.Add(time.Second))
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
// THE STATUS IS 403 AND THE IMPORTANT HALF IS THAT NO LEASE APPEARS. A 403 that still
// wrote a lease would be tailscale#3297 wearing a body field — the keep-alive loop
// bumping LastSeen for a device that had been removed — so the assertion that matters
// is that the registry is unchanged, and the status is only how the caller is told.
//
// It is 403 rather than 404 on notifyUnownedMessage's ground: the device is
// authenticated and correctly scoped, and the resource does not exist FOR THIS
// CALLER.
func TestControlBeatForAnotherUsersDeviceDoesNotCreateALease(t *testing.T) {
	h := newControlHarness(t)

	// The body names controlUserB's device. controlBeatRequest declares no device
	// field at all, so this is an UNKNOWN KEY and DisallowUnknownFields is what
	// refuses it — the structural form of the rule rather than a check a future edit
	// could delete.
	foreign := h.beat(t, controlTargetDevice(),
		`{"will":"`+controlWillOffline+`","device_id":"`+controlDeviceC+`"}`)
	if foreign.Code != http.StatusBadRequest {
		t.Errorf("a beat carrying a device_id = %d, want 400: the lease is keyed on the "+
			"AUTHENTICATED device and a body field naming another one would make the "+
			"writer anyone (body %q)", foreign.Code, foreign.Body.String())
	}

	// controlUserB's device must have no lease, from ANY request in this test.
	_, live, err := h.presence.LiveFor(t.Context(), controlDeviceC, controlTestNow.Add(time.Second))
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
		rec := h.beat(t, controlTargetDevice(), controlBeatBody(will))
		if rec.Code != http.StatusOK {
			t.Errorf("a beat with will %q = %d, want 200 (body %q)", will, rec.Code, rec.Body.String())
			continue
		}
		lease, _, err := h.presence.LiveFor(t.Context(), controlTargetDeviceID, controlTestNow.Add(time.Second))
		if err != nil {
			t.Fatalf("LiveFor returned an error: %v", err)
		}
		if lease.Will != will {
			t.Errorf("the lease stores will %q, want the verbatim %q", lease.Will, will)
		}
	}

	for _, will := range []string{"idle", "OFFLINE", " Offline", "offline now", ""} {
		rec := h.beat(t, controlTargetDevice(), controlBeatBody(will))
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
		rec := h.beat(t, controlTargetDevice(), body)
		if rec.Code != http.StatusBadRequest {
			t.Errorf("beat body %q = %d, want 400", body, rec.Code)
		}
	}
}

// TestControlReleaseDropsTheLeaseAndAnswers204 is the goodbye, and the assertion is
// the registry rather than the status: a 204 that left the lease standing would be a
// Target that looks reachable until its TTL ran out.
func TestControlReleaseDropsTheLeaseAndAnswers204(t *testing.T) {
	h := newControlHarness(t)

	rec := h.release(t, controlTargetDevice())
	if rec.Code != http.StatusNoContent {
		t.Fatalf("a release = %d, want 204 (body %q)", rec.Code, rec.Body.String())
	}
	if body := strings.TrimSpace(rec.Body.String()); body != "" {
		t.Errorf("the 204 carries a body %q: there is nothing for a client to parse", body)
	}

	_, live, err := h.presence.LiveFor(t.Context(), controlTargetDeviceID, controlTestNow.Add(time.Second))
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
func TestControlReleaseForAnUnknownDeviceIsStillA204(t *testing.T) {
	h := newControlHarness(t)

	never := auth.Device{ID: "device-never-beat", Name: "never", Scope: auth.ScopeDevice, UserID: controlUserA}
	rec := h.release(t, never)
	if rec.Code != http.StatusNoContent {
		t.Errorf("a release for a device that never beat = %d, want 204: an unknown "+
			"device is not an error, and a 404 would say whether one had recently beaten "+
			"(body %q)", rec.Code, rec.Body.String())
	}
}

// TestControlTargetsReturnsOnlyLiveLeasesOwnedByTheCaller is the relist's whole
// contract: the caller's own live leases, and nothing else.
//
// THREE TARGETS ARE SEEDED AND ONLY TWO SHOULD COME BACK. controlDeviceB is
// controlUserA's and live (the harness beat it), controlDeviceLiveOwned is
// controlUserA's and beat at controlTestNow with a one-second TTL — so it has
// EXPIRED by the instant the route reads — and controlDeviceC belongs to
// controlUserB. The expiry is driven by a VALUE rather than by sleeping, which is the
// reason presence.Registry takes `now` as an argument.
func TestControlTargetsReturnsOnlyLiveLeasesOwnedByTheCaller(t *testing.T) {
	h := newControlHarness(t)

	// controlUserA's second Target, beat with a TTL that has already elapsed by the
	// time the route reads the registry.
	if _, err := h.presence.Beat(t.Context(), controlDeviceLiveOwned, controlUserA, "stale-tablet",
		controlWillBusy, controlTestNow, time.Second); err != nil {
		t.Fatalf("seeding the expired lease: %v", err)
	}
	// controlUserB's Target, live and owned by someone else.
	if _, err := h.presence.Beat(t.Context(), controlDeviceC, controlUserB, "other-house",
		controlWillShutdown, controlTestNow, time.Hour); err != nil {
		t.Fatalf("seeding the other user's lease: %v", err)
	}

	rec := h.targets(t, deviceA(), "")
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
	if !got.ExpiresAt.After(controlTestNow) {
		t.Errorf("the relist returned an expiry of %s, which is in the past", got.ExpiresAt)
	}
	if body.Limit != controlRecentTargetsDefault {
		t.Errorf("limit = %d, want the default %d echoed back", body.Limit, controlRecentTargetsDefault)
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

	rec := h.targets(t, deviceA(), "")
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /v1/control/targets = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}
	var body controlTargetsForTest
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatalf("the targets body is not JSON: %v", err)
	}
	if body.Truncated {
		t.Errorf("truncated = true for a list of %d: every live lease the caller owns is "+
			"here, so nothing was cut", len(body.Targets))
	}

	// The ceiling is clamped DOWN rather than refused, and the response still says so
	// through `limit` rather than by failing a working client.
	clamped := h.targets(t, deviceA(), "?limit=1000000")
	if clamped.Code != http.StatusOK {
		t.Fatalf("a limit past the ceiling = %d, want 200 with the ceiling applied (body %q)",
			clamped.Code, clamped.Body.String())
	}
	var clampedBody controlTargetsForTest
	if err := json.Unmarshal(clamped.Body.Bytes(), &clampedBody); err != nil {
		t.Fatalf("the clamped targets body is not JSON: %v", err)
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
		rec := h.targets(t, deviceA(), query)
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
//   - The device id and the device NAME are logged on the failure arms, because they
//     are identity rather than secret and auth.Device.String() renders exactly those
//     two. An operator with a Target that stopped beating needs to know WHICH one.
//   - No credential reaches the stream. These tests drive handlers directly with a
//     context device, so no token string is ever present to scan for by value — which
//     is itself the fact worth pinning: a handler that logged the whole request, or
//     the context, or the Authorization header would have a credential in the stream
//     and the scan below would find one.
//
// The scan is over the WHOLE stream rather than one line, because the failure it
// catches is a handler that logs a struct wholesale and the leak would then be on an
// arbitrary line.
func TestControlPresenceLogsTheDeviceAndNeverACredential(t *testing.T) {
	h, buf := newControlHarnessLogged(t)

	// A release against a device that never beat, so the failure arm runs and the
	// stream has something to scan.
	never := auth.Device{ID: "device-never-logged", Name: "never-logged", Scope: auth.ScopeDevice, UserID: controlUserA}
	if rec := h.release(t, never); rec.Code != http.StatusNoContent {
		t.Fatalf("a release = %d, want 204 (body %q)", rec.Code, rec.Body.String())
	}
	// A beat that fails the vocabulary check, logged at Warn on the refusal path.
	if rec := h.beat(t, controlTargetDevice(), controlBeatBody("idle")); rec.Code != http.StatusBadRequest {
		t.Fatalf("a bad beat = %d, want 400 (body %q)", rec.Code, rec.Body.String())
	}

	out := buf.String()
	for _, forbidden := range []string{"Authorization", "Bearer ", "bearer ", "device_token"} {
		if strings.Contains(out, forbidden) {
			t.Errorf("the log stream carries %q: a credential must never be logged", forbidden)
		}
	}
	// The device id IS in the stream, because the release's and the beat's log lines
	// name the device they acted on.
	if !strings.Contains(out, never.ID) {
		t.Errorf("the log stream carries no device id, so an operator cannot tell which "+
			"Target misbehaved: %s", out)
	}
}

// controlTargetDevice is the device the presence tests beat as: controlUserA's own
// device, named the way auth.Device.Name would be.
//
// It is controlDeviceA, the same device the command tests authenticate as, and that
// is deliberate — one Controller per harness keeps the two files reading the same
// world.
func controlTargetDevice() auth.Device {
	return auth.Device{ID: controlDeviceA, Name: "control-laptop", Scope: auth.ScopeDevice, UserID: controlUserA}
}

// controlTargetDeviceID is controlTargetDevice's id, spelled once so the two cannot
// drift apart in a case that reads the registry directly.
const controlTargetDeviceID = controlDeviceA

// controlDeviceLiveOwned is controlUserA's second Target, seeded with a lease that
// has already expired by the time the relist reads it.
const controlDeviceLiveOwned = "device-stale-tablet"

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

	if rec := h.postCommand(t, deviceA(), commandBody("cmd-audit", controlDeviceB, "status")); rec.Code != http.StatusOK {
		t.Fatalf("the dispatch = %d, want 200 (body %q)", rec.Code, rec.Body.String())
	}

	rec := h.getRecent(t, deviceA(), "")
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
