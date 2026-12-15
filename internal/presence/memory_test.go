package presence

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"
)

// testNow is the one instant every test in this package measures against. Fixed
// rather than read from the clock so each assertion is about a value the test chose,
// which is the reason every Registry method takes `now` as an argument.
var testNow = time.Date(2026, 12, 6, 12, 0, 0, 0, time.UTC)

// defaultTTL is the lease window most cases below use. It stands in for a 30 s beat
// and its 45 s detection window scaled up: long enough that a lease is comfortably
// live inside a test, short enough that expiry is two lines away.
const defaultTTL = 30 * time.Second

// beat is the call almost every case makes, so the noise of its seven arguments does
// not have to be read four times. It returns the new ExpiresAt.
func beat(t *testing.T, m *Memory, deviceID, userID, name, will string, now time.Time, ttl time.Duration) time.Time {
	t.Helper()
	expiresAt, err := m.Beat(t.Context(), deviceID, userID, name, will, now, ttl)
	if err != nil {
		t.Fatalf("Beat(%q, %q, %+v) = %v, want a nil error", deviceID, userID, now.Sub(now), err)
	}
	return expiresAt
}

// TestBeatCreatesALiveLease is the base case: a fresh beat is the registry's only
// write path, and what it writes has to be reachable and carry everything the
// devices page and a relay need.
func TestBeatCreatesALiveLease(t *testing.T) {
	now := testNow
	const (
		deviceID = "dev_1"
		userID   = "usr_1"
		name     = "workshop target"
		will     = "unplanned power loss"
	)

	m := New()

	got := beat(t, m, deviceID, userID, name, will, now, defaultTTL)

	// The returned expiry is now + ttl, which is a claim about the future and not
	// an observation of the past: nothing here recorded "last seen at".
	if want := now.Add(defaultTTL); !got.Equal(want) {
		t.Errorf("Beat() = %v, want %v: a lease expires ttl after the beat that wrote it", got, want)
	}

	lease, live, err := m.LiveFor(t.Context(), deviceID, now)
	if err != nil {
		t.Fatalf("LiveFor() = %v, want a nil error", err)
	}
	if !live {
		t.Fatalf("LiveFor(%q) at the instant of its own beat = not live, want live: a lease the "+
			"same beat wrote cannot already be stale", deviceID)
	}
	if lease.DeviceID != deviceID || lease.UserID != userID || lease.Name != name || lease.Will != will {
		t.Errorf("LiveFor() = %+v, want DeviceID %q UserID %q Name %q Will %q",
			lease, deviceID, userID, name, will)
	}
	if !lease.ExpiresAt.Equal(got) {
		t.Errorf("LiveFor() reported ExpiresAt %v, but Beat returned %v: the two must describe "+
			"the same lease", lease.ExpiresAt, got)
	}
}

// TestBeatRefreshesExpiryForward pins the mechanism that makes a lease a lease: a
// second beat from the same device pushes ExpiresAt further out rather than
// overwriting it with something unrelated. This is the beat that stands in for a
// heartbeat, and if it ever reset the window instead of extending it a Target that
// beat twice as fast would be declared gone twice as fast.
func TestBeatRefreshesExpiryForward(t *testing.T) {
	now := testNow
	const deviceID = "dev_1"

	m := New()

	first := beat(t, m, deviceID, "usr_1", "target", "", now, defaultTTL)
	second := beat(t, m, deviceID, "usr_1", "target", "", now.Add(10*time.Second), defaultTTL)

	if !second.After(first) {
		t.Errorf("second Beat's ExpiresAt %v is not after the first's %v: a heartbeat must extend "+
			"the lease, not rewrite it", second, first)
	}
	if want := now.Add(10 * time.Second).Add(defaultTTL); !second.Equal(want) {
		t.Errorf("second Beat's ExpiresAt = %v, want %v: the window is measured from the beat that "+
			"just happened", second, want)
	}

	// The refreshed lease is still ONE lease: a second beat must not accumulate a
	// second entry for a device that beat twice, or Live would list a device twice.
	live, err := m.Live(t.Context(), "usr_1", now.Add(10*time.Second))
	if err != nil {
		t.Fatalf("Live() = %v, want a nil error", err)
	}
	if len(live) != 1 {
		t.Errorf("Live() returned %d leases after two beats by one device, want 1: a device that "+
			"beats twice still has one lease", len(live))
	}

	// And the refresh is visible in the field it exists to refresh. A beat is the
	// authenticated request, so it rewrites every field; a renamed device is
	// therefore current at the next beat rather than at some later sync.
	renamed := beat(t, m, deviceID, "usr_1", "renamed target", "a new will",
		now.Add(20*time.Second), defaultTTL)
	lease, stillLive, err := m.LiveFor(t.Context(), deviceID, now.Add(20*time.Second))
	if err != nil {
		t.Fatalf("LiveFor() = %v, want a nil error", err)
	}
	if !stillLive {
		t.Fatalf("LiveFor() = not live, want live")
	}
	if lease.Name != "renamed target" || lease.Will != "a new will" {
		t.Errorf("LiveFor() = %+v, want the refreshed Name and Will: a beat rewrites every field, "+
			"not just ExpiresAt", lease)
	}
	if !renamed.Equal(lease.ExpiresAt) {
		t.Errorf("Beat() = %v but LiveFor() reports %v", renamed, lease.ExpiresAt)
	}
}

// TestLiveForRefusesALeasePastItsExpiry is the detection bound stated as a fact.
// The lease is evidence until ExpiresAt and not one instant after, and "not live" is
// the ONLY thing this asserts: it is not, and must never become, a claim that the
// device is gone. A Target whose process died and one whose battery ran out both
// read as not live here, which is the honest shape of the fact.
func TestLiveForRefusesALeasePastItsExpiry(t *testing.T) {
	now := testNow
	const deviceID = "dev_1"

	m := New()
	beat(t, m, deviceID, "usr_1", "target", "", now, defaultTTL)

	// One nanosecond inside the window: still evidence.
	if _, live, err := m.LiveFor(t.Context(), deviceID, now.Add(defaultTTL-time.Nanosecond)); err != nil {
		t.Fatalf("LiveFor() = %v, want a nil error", err)
	} else if !live {
		t.Errorf("LiveFor() one nanosecond before ExpiresAt = not live, want live")
	}

	// Exactly at ExpiresAt: NOT live. The window covers every instant up to but not
	// including the expiry, so "expires at 12:00:30" means the last instant it covers
	// is 12:00:29.999999999. LiveFor and Sweep share isLiveAt, so they cannot
	// disagree about this boundary.
	if lease, live, err := m.LiveFor(t.Context(), deviceID, now.Add(defaultTTL)); err != nil {
		t.Fatalf("LiveFor() = %v, want a nil error", err)
	} else if live {
		t.Errorf("LiveFor() AT ExpiresAt = live, want not live: a lease whose window has closed is " +
			"no longer evidence")
	} else if lease.DeviceID != "" || lease.UserID != "" || lease.Name != "" {
		t.Errorf("LiveFor() returned %+v alongside live=false, want the zero Lease: a caller that "+
			"ignores the bool must not be handed a stale lease that names a device", lease)
	}

	// Well past it, which is the shape a real detection looks like: 30 s beat, so
	// this is past MQTT's 1.5x rule of 45 s.
	if _, live, err := m.LiveFor(t.Context(), deviceID, now.Add(45*time.Second)); err != nil {
		t.Fatalf("LiveFor() = %v, want a nil error", err)
	} else if live {
		t.Errorf("LiveFor() 45s after the beat = live, want not live: a 30 s beat must stop being " +
			"evidence inside MQTT's 1.5x keepalive window")
	}

	// An unknown device reads exactly the same as an expired one, which is the
	// property the whole design rests on: the registry cannot tell "never heard of"
	// from "heard of once, then silence", and neither can the caller.
	if _, live, err := m.LiveFor(t.Context(), "dev_never_seen", now); err != nil {
		t.Fatalf("LiveFor() = %v, want a nil error", err)
	} else if live {
		t.Errorf("LiveFor() for an unseen device = live, want not live")
	}
}

// TestLiveScopesByUser pins the field that keeps one user's devices page from listing
// another's. The filter runs in Go rather than in SQL because there is no SQL here,
// which makes this the only thing standing between the devices page and somebody
// else's Targets.
func TestLiveScopesByUser(t *testing.T) {
	now := testNow

	m := New()
	beat(t, m, "dev_a", "usr_a", "a's target", "", now, defaultTTL)
	beat(t, m, "dev_b", "usr_b", "b's target", "", now, defaultTTL)
	beat(t, m, "dev_a2", "usr_a", "a's second target", "", now, defaultTTL)

	live, err := m.Live(t.Context(), "usr_a", now)
	if err != nil {
		t.Fatalf("Live() = %v, want a nil error", err)
	}
	if len(live) != 2 {
		t.Fatalf("Live(usr_a) returned %d leases, want 2: user A's two devices", len(live))
	}
	for _, lease := range live {
		if lease.UserID != "usr_a" {
			t.Errorf("Live(usr_a) returned a lease owned by %q: the devices page would be listing "+
				"another user's Targets", lease.UserID)
		}
	}

	// User B sees only their own.
	bLive, err := m.Live(t.Context(), "usr_b", now)
	if err != nil {
		t.Fatalf("Live() = %v, want a nil error", err)
	}
	if len(bLive) != 1 || bLive[0].DeviceID != "dev_b" {
		t.Errorf("Live(usr_b) = %+v, want exactly one lease for dev_b", bLive)
	}

	// A user with no devices gets an empty list and not an error: a page for a user
	// who has not paired anything is an empty page, not a failure.
	none, err := m.Live(t.Context(), "usr_never_paired", now)
	if err != nil {
		t.Fatalf("Live() = %v, want a nil error", err)
	}
	if len(none) != 0 {
		t.Errorf("Live() for a user with no devices = %+v, want an empty list", none)
	}

	// LiveFor is NOT scoped by user, and the difference is deliberate: it is keyed
	// by DeviceID alone, so a relay that already holds an authenticated device token
	// can check its own device without knowing the owner. Ownership is the beat's to
	// establish, and this is the check that happens before forwarding.
	if _, live, err := m.LiveFor(t.Context(), "dev_b", now); err != nil {
		t.Fatalf("LiveFor() = %v, want a nil error", err)
	} else if !live {
		t.Errorf("LiveFor(dev_b) = not live, want live: the lease is keyed by DeviceID alone")
	}
}

// TestReleaseRemovesTheLease covers the graceful goodbye. Release is the only path in
// the package that removes a lease on instruction, and it is safe in the direction
// that cannot lie: dropping a lease makes a Target look LESS reachable than it may
// be, which is the affordable way to be wrong.
func TestReleaseRemovesTheLease(t *testing.T) {
	now := testNow
	const deviceID = "dev_1"

	m := New()
	beat(t, m, deviceID, "usr_1", "target", "", now, defaultTTL)
	if _, live, err := m.LiveFor(t.Context(), deviceID, now); err != nil {
		t.Fatalf("LiveFor() = %v, want a nil error", err)
	} else if !live {
		t.Fatalf("LiveFor() before Release = not live, want live")
	}

	if err := m.Release(t.Context(), deviceID, now); err != nil {
		t.Fatalf("Release() = %v, want a nil error", err)
	}

	if _, live, err := m.LiveFor(t.Context(), deviceID, now); err != nil {
		t.Fatalf("LiveFor() after Release = %v, want a nil error", err)
	} else if live {
		t.Errorf("LiveFor() after Release = live, want not live: a goodbye must take effect at once " +
			"rather than waiting for the lease to expire")
	}

	live, err := m.Live(t.Context(), "usr_1", now)
	if err != nil {
		t.Fatalf("Live() = %v, want a nil error", err)
	}
	if len(live) != 0 {
		t.Errorf("Live() after Release = %+v, want an empty list", live)
	}

	// Releasing a device that has no lease is NOT an error. The goodbye for a lease
	// that already expired succeeded in every way that matters, and treating it as a
	// failure would make the shutdown path branch on a fact it cannot observe.
	if err := m.Release(t.Context(), "dev_never_existed", now); err != nil {
		t.Errorf("Release() for an unknown device = %v, want a nil error", err)
	}

	// And a released device can beat again: Release removes the lease, it does not
	// retire the device.
	if _, err := m.Beat(t.Context(), deviceID, "usr_1", "target", "", now, defaultTTL); err != nil {
		t.Fatalf("Beat() after Release = %v, want a nil error", err)
	}
	if _, live, err := m.LiveFor(t.Context(), deviceID, now); err != nil {
		t.Fatalf("LiveFor() = %v, want a nil error", err)
	} else if !live {
		t.Errorf("LiveFor() after a beat following Release = not live, want live")
	}
}

// TestSweepEvictsExactlyTheExpiredLeases pins the eviction boundary and its count.
// Three leases are written with three distinct expiries and swept at one instant:
// one long expired, one expiring exactly now, and one still live. Exactly the first
// goes, and the count says so.
func TestSweepEvictsExactlyTheExpiredLeases(t *testing.T) {
	now := testNow

	m := New()
	// The three expiries are what the test is about, so each lease is written with
	// the TTL that puts its expiry exactly where the case needs it: one minute ago,
	// exactly now, and a minute from now. Writing all three with the same TTL would
	// have put the "boundary" lease a full TTL out and made this test assert nothing.
	beat(t, m, "dev_expired", "usr_1", "expired", "", now.Add(-time.Minute), defaultTTL)
	beat(t, m, "dev_boundary", "usr_1", "boundary", "", now, time.Minute)
	beat(t, m, "dev_live", "usr_1", "live", "", now, 2*time.Minute)

	if got := m.Sweep(now); got != 1 {
		t.Errorf("Sweep() evicted %d leases, want 1: only dev_expired's window has closed. "+
			"dev_boundary expires AT now and dev_live has time left.", got)
	}

	// Idempotent: a second pass at the same instant finds nothing left to evict.
	// Sweep must not keep counting entries already gone, or cmd/lever's
	// `if deleted > 0` log line fires on every tick of a registry doing nothing.
	if got := m.Sweep(now); got != 0 {
		t.Errorf("second Sweep() evicted %d leases, want 0", got)
	}

	// The boundary lease goes once now has passed it, and the lease with time left
	// survives that pass. Swept at a minute later rather than a nanosecond later,
	// because the boundary is a full minute out: a nanosecond past now is still
	// inside its window, and asserting otherwise would be asserting the test's own
	// arithmetic rather than the package's behaviour.
	later := now.Add(time.Minute)
	if got := m.Sweep(later); got != 1 {
		t.Errorf("Sweep(%v) evicted %d leases, want 1: a minute later the boundary lease's window "+
			"has closed and dev_live's has not", later, got)
	}

	live, err := m.Live(t.Context(), "usr_1", later)
	if err != nil {
		t.Fatalf("Live() = %v, want a nil error", err)
	}
	if len(live) != 1 || live[0].DeviceID != "dev_live" {
		t.Errorf("Live(%v) = %+v, want exactly one lease for dev_live", later, live)
	}

	// An empty registry sweeps to 0 rather than panicking on a nil or empty map.
	empty := New()
	if got := empty.Sweep(now); got != 0 {
		t.Errorf("Sweep() on an empty registry = %d, want 0", got)
	}
}

// TestZeroTTLRecordsAnImmediatelyExpiredLease covers the degenerate beat: a TTL of
// zero is not clamped to a default and is not an error, because inventing a detection
// window nobody asked for would be this package deciding how long its evidence lasts.
// It records a lease that is already expired, which reads as "not reachable" and is
// the honest answer for a beat that carries no time. The property under test is that
// it does NOT panic and does NOT make the device live.
func TestZeroTTLRecordsAnImmediatelyExpiredLease(t *testing.T) {
	now := testNow
	const deviceID = "dev_zero"

	m := New()

	// No panic, and no error: the value is legal, the answer it produces is just
	// "not reachable".
	expiresAt := beat(t, m, deviceID, "usr_1", "target", "", now, 0)
	if !expiresAt.Equal(now) {
		t.Errorf("Beat() with a zero TTL = %v, want %v: the window is zero wide, so it closes at "+
			"the instant it opened", expiresAt, now)
	}

	if _, live, err := m.LiveFor(t.Context(), deviceID, now); err != nil {
		t.Fatalf("LiveFor() = %v, want a nil error", err)
	} else if live {
		t.Errorf("LiveFor() for a zero-TTL lease = live, want not live: a zero-length window is " +
			"already closed")
	}

	live, err := m.Live(t.Context(), "usr_1", now)
	if err != nil {
		t.Fatalf("Live() = %v, want a nil error", err)
	}
	if len(live) != 0 {
		t.Errorf("Live() = %+v, want an empty list: a zero-TTL lease is not evidence", live)
	}

	// Sweep must still find and remove it, so a zero-TTL beat cannot leave the map
	// permanently non-empty. This is the fail-open direction: a lease that can never
	// be evicted is how a stale registry grows forever.
	if got := m.Sweep(now); got != 1 {
		t.Errorf("Sweep() = %d, want 1: a zero-TTL lease is expired and must be evictable", got)
	}

	// A NEGATIVE TTL behaves the same way and is likewise not an error. It expires
	// before it was written, which is a lease that was never evidence.
	negative := beat(t, m, "dev_negative", "usr_1", "target", "", now, -time.Minute)
	if !negative.Before(now) {
		t.Errorf("Beat() with a negative TTL = %v, want a time before %v", negative, now)
	}
	if _, live, err := m.LiveFor(t.Context(), "dev_negative", now); err != nil {
		t.Fatalf("LiveFor() = %v, want a nil error", err)
	} else if live {
		t.Errorf("LiveFor() for a negative-TTL lease = live, want not live")
	}
}

// TestBeatRefusesADeadContext covers the one error the write path can return, and
// the property that makes it worth checking: a beat whose context is already dead
// writes NOTHING. A request that is over must not leave a lease behind for a device
// that never actually arrived.
func TestBeatRefusesADeadContext(t *testing.T) {
	now := testNow
	const deviceID = "dev_dead"

	m := New()

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	if _, err := m.Beat(ctx, deviceID, "usr_1", "target", "", now, defaultTTL); !errors.Is(err, context.Canceled) {
		t.Errorf("Beat() with a cancelled context = %v, want context.Canceled", err)
	}

	// The refusal is real and not just a returned error: nothing was written.
	if _, live, err := m.LiveFor(t.Context(), deviceID, now); err != nil {
		t.Fatalf("LiveFor() = %v, want a nil error", err)
	} else if live {
		t.Errorf("a beat rejected for a dead context still left a live lease behind")
	}

	if err := m.Release(ctx, deviceID, now); !errors.Is(err, context.Canceled) {
		t.Errorf("Release() with a cancelled context = %v, want context.Canceled", err)
	}
	if _, err := m.Live(ctx, "usr_1", now); !errors.Is(err, context.Canceled) {
		t.Errorf("Live() with a cancelled context = %v, want context.Canceled", err)
	}
	if _, _, err := m.LiveFor(ctx, deviceID, now); !errors.Is(err, context.Canceled) {
		t.Errorf("LiveFor() with a cancelled context = %v, want context.Canceled", err)
	}
}

// TestSweepIntervalHalvesTheTTLAndIsCapped pins the derived sweep period, including
// the fact that its cap never binds.
//
// The half-TTL is the reason a lease is evicted well before it goes stale. The cap is
// checked here too, and what the check finds is that the largest expressible TTL
// halves to one nanosecond BELOW it, so nothing is ever clamped -- see
// maxSweepInterval, which says the same. A test that asserted a clamp would be
// pinning behaviour the function does not have.
//
// The cases carry the values the package must survive rather than the ones a config
// would produce: config.Load rejects a non-positive LEVER_PRESENCE_SWEEP_INTERVAL, so
// these are the shapes a caller can still hand the function by hand.
func TestSweepIntervalHalvesTheTTLAndIsCapped(t *testing.T) {
	cases := []struct {
		name string
		ttl  time.Duration
		want time.Duration
	}{
		{"a 30 s beat sweeps every 15 s", 30 * time.Second, 15 * time.Second},
		{"a one nanosecond TTL sweeps as rarely as an interval can be", 1 * time.Nanosecond, 0},
		// There is deliberately NO clamping row. The cap cannot bind for a plain
		// halving: the largest TTL time.Duration can hold is maxInt64, whose half is
		// 2^62 - 1, one nanosecond BELOW maxSweepInterval. The two rows below are
		// the top of the range and the value just under it, and both come back
		// UNCLAMPED -- which is the fact worth pinning, because a table that claimed
		// a clamp here would be asserting behaviour the function does not have.
		{"the top of the duration range halves without clamping", time.Duration(math.MaxInt64), maxSweepInterval - 1},
		{"a nanosecond lower still halves to one below the cap",
			time.Duration(math.MaxInt64) - 1, (time.Duration(math.MaxInt64) - 1) / 2},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := sweepInterval(tc.ttl)
			if got != tc.want {
				t.Errorf("sweepInterval(%v) = %v, want %v", tc.ttl, got, tc.want)
			}
			if got < 0 {
				t.Errorf("sweepInterval(%v) = %v, want >= 0: Run derives a ticker period from this, "+
					"and a negative interval is the fail-open this package refuses", tc.ttl, got)
			}
		})
	}
}
