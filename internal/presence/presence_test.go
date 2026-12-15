package presence

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"testing"
	"time"
)

// registry is satisfied by *Memory, asserted at compile time so a signature drift is
// a build failure rather than a runtime surprise in whichever package first held the
// interface.
//
// It is deliberately NOT an assertion that Run is part of the interface. Run is a
// method on *Memory and not on Registry -- the same choice internal/ratelimit's
// Limiter makes, because internal/server's Deps slot needs only the read methods --
// so this assertion holds whether or not anyone ever calls Run.
var _ Registry = (*Memory)(nil)

// TestLiveIsSortedByName pins the ordering the devices page depends on.
//
// The map is keyed by DeviceID and Go randomises map iteration order, so an
// unsorted Live would reshuffle the page on every refresh. Sorting by Name rather
// than by DeviceID is the point: a page shows names, and a stable order is only
// visible to whoever is reading it if the key it sorts by is the key it reads by.
//
// The leases are written in an order that is deliberately NOT alphabetical, so a
// Live that returned map order -- or insertion order, which a slice-backed store
// would give for free -- fails here rather than passing by luck.
func TestLiveIsSortedByName(t *testing.T) {
	now := testNow

	m := New()
	// Written zeta, alpha, mu, delta: four names whose sort order shares nothing
	// with the order they arrived in, and none of which is a prefix of another.
	written := []struct {
		deviceID string
		name     string
	}{
		{"dev_z", "zeta target"},
		{"dev_a", "alpha target"},
		{"dev_m", "mu target"},
		{"dev_d", "delta target"},
	}
	for _, w := range written {
		if _, err := m.Beat(t.Context(), w.deviceID, "usr_1", w.name, "", now, defaultTTL); err != nil {
			t.Fatalf("Beat(%q) = %v, want a nil error", w.deviceID, err)
		}
	}

	live, err := m.Live(t.Context(), "usr_1", now)
	if err != nil {
		t.Fatalf("Live() = %v, want a nil error", err)
	}

	wantNames := []string{"alpha target", "delta target", "mu target", "zeta target"}
	if len(live) != len(wantNames) {
		t.Fatalf("Live() returned %d leases, want %d", len(live), len(wantNames))
	}
	for i, want := range wantNames {
		if live[i].Name != want {
			t.Errorf("Live()[%d].Name = %q, want %q: the devices page sorts by Name, so a list that "+
				"reorders itself between renders reads as a page that cannot decide what it shows",
				i, live[i].Name, want)
		}
	}

	// Repeated calls return the same order, which is the property the page actually
	// depends on: a refresh must not move a row the user is looking at.
	for range 5 {
		again, err := m.Live(t.Context(), "usr_1", now)
		if err != nil {
			t.Fatalf("Live() = %v, want a nil error", err)
		}
		for i := range again {
			if again[i].Name != wantNames[i] {
				t.Fatalf("Live() is not stable across calls: got %q at %d, want %q",
					again[i].Name, i, wantNames[i])
			}
		}
	}

	// A single lease and an empty result are both trivially ordered, and an empty
	// one must not be a nil-pointer surprise for a caller that ranges over it.
	if _, err := m.Live(t.Context(), "usr_empty", now); err != nil {
		t.Errorf("Live() for a user with no devices = %v, want a nil error", err)
	}
}

// TestLiveSortsOnlyWithinOneUser checks that the Name ordering does not leak across
// the user boundary: the sort is applied to the filtered list, so a user whose names
// interleave with another's still gets their own rows in order.
func TestLiveSortsOnlyWithinOneUser(t *testing.T) {
	now := testNow

	m := New()
	// Interleaved: two users, four names, arriving out of order for both.
	beat(t, m, "dev_1", "usr_b", "bravo", "", now, defaultTTL)
	beat(t, m, "dev_2", "usr_a", "alpha", "", now, defaultTTL)
	beat(t, m, "dev_3", "usr_b", "bravo-b", "", now, defaultTTL)
	beat(t, m, "dev_4", "usr_a", "alpha-b", "", now, defaultTTL)

	aLive, err := m.Live(t.Context(), "usr_a", now)
	if err != nil {
		t.Fatalf("Live() = %v, want a nil error", err)
	}
	if len(aLive) != 2 || aLive[0].Name != "alpha" || aLive[1].Name != "alpha-b" {
		t.Errorf("Live(usr_a) = %+v, want [alpha alpha-b] in that order", aLive)
	}

	bLive, err := m.Live(t.Context(), "usr_b", now)
	if err != nil {
		t.Fatalf("Live() = %v, want a nil error", err)
	}
	if len(bLive) != 2 || bLive[0].Name != "bravo" || bLive[1].Name != "bravo-b" {
		t.Errorf("Live(usr_b) = %+v, want [bravo bravo-b] in that order", bLive)
	}
}

// TestLiveExcludesExpiredLeasesWhileSorted pins the two filters together: a lease
// that has expired is not merely invisible, it must not survive to disturb the
// ordering of the ones that are.
func TestLiveExcludesExpiredLeasesWhileSorted(t *testing.T) {
	now := testNow

	m := New()
	// "aaa" is the one that expires first, so if expiry were checked after the sort
	// or not at all it would sit at the front of the list and be obvious.
	beat(t, m, "dev_gone", "usr_1", "aaa expired", "", now.Add(-2*defaultTTL), defaultTTL)
	beat(t, m, "dev_keep", "usr_1", "mmm live", "", now, defaultTTL)
	beat(t, m, "dev_zzz", "usr_1", "zzz live", "", now, defaultTTL)

	live, err := m.Live(t.Context(), "usr_1", now)
	if err != nil {
		t.Fatalf("Live() = %v, want a nil error", err)
	}
	// "aaa expired" was written two full TTLs ago, so its window closed a TTL ago
	// and it is gone from this list; the two survivors keep their order.
	if len(live) != 2 {
		t.Fatalf("Live() returned %d leases, want 2: the expired one is not evidence", len(live))
	}
	if live[0].Name != "mmm live" || live[1].Name != "zzz live" {
		t.Errorf("Live() = [%q %q], want [mmm live zzz live]", live[0].Name, live[1].Name)
	}
}

// TestLiveForReturnsACopyNotRegistryState checks that the lease a caller receives is
// a copy. A caller mutating it must not be able to extend somebody else's lease or
// rename a device on the registry, which is what holding *Lease by pointer in the map
// would allow if the pointer were handed out.
//
// The three writes below are the point of the test, not scaffolding, so each one is
// read back -- once as a premise guard on the value being mutated, once as a
// comparison against the registry -- rather than left to a linter to call dead.
func TestLiveForReturnsACopyNotRegistryState(t *testing.T) {
	now := testNow
	const deviceID = "dev_1"

	// Held in a named value rather than repeated as an expression at the four places
	// below that read it: the lease's own expiry is the instant both the extension and
	// the non-extension are measured against.
	wantExpiry := now.Add(defaultTTL)

	m := New()
	if _, err := m.Beat(t.Context(), deviceID, "usr_1", "original", "will", now, defaultTTL); err != nil {
		t.Fatalf("Beat() = %v, want a nil error", err)
	}

	lease, live, err := m.LiveFor(t.Context(), deviceID, now)
	if err != nil {
		t.Fatalf("LiveFor() = %v, want a nil error", err)
	}
	if !live {
		t.Fatalf("LiveFor() = not live, want live")
	}

	// Mutate the copy as far as it goes: rename it, hand it to another owner, and
	// extend it by a year.
	lease.Name = "mutated by the caller"
	lease.ExpiresAt = now.Add(365 * 24 * time.Hour)
	lease.UserID = "usr_intruder"

	// The premise guard: every one of the three writes has to have landed on the value
	// in hand, or nothing this test concludes about the registry below would mean
	// anything. Read the way they are written rather than compared to a literal, so
	// each write's reader is the line the write is about.
	if lease.Name != "mutated by the caller" ||
		lease.UserID != "usr_intruder" ||
		!lease.ExpiresAt.Equal(now.Add(365*24*time.Hour)) {
		t.Fatalf("mutating the Lease LiveFor returned did not take effect on it: %+v, "+
			"want Name %q, UserID %q, ExpiresAt %v -- the value the registry must stay "+
			"unreachable through is not the one this test mutated",
			lease, "mutated by the caller", "usr_intruder", now.Add(365*24*time.Hour))
	}

	fresh, liveAgain, err := m.LiveFor(t.Context(), deviceID, now)
	if err != nil {
		t.Fatalf("LiveFor() = %v, want a nil error", err)
	}
	if !liveAgain {
		t.Fatalf("LiveFor() after mutating a returned copy = not live, want live")
	}
	if fresh.Name != "original" {
		t.Errorf("LiveFor() after the caller mutated a returned copy reports Name %q, want %q: "+
			"the registry must not be reachable through a handed-out value", fresh.Name, "original")
	}
	if fresh.UserID != "usr_1" {
		t.Errorf("LiveFor() reports UserID %q after the caller mutated a returned copy, want usr_1",
			fresh.UserID)
	}
	if fresh.ExpiresAt.Equal(now.Add(365 * 24 * time.Hour)) {
		t.Errorf("LiveFor() reports an expiry the caller wrote itself: a lease was extended without " +
			"a beat, which is the tailscale#3297 shape this package refuses")
	}
	// Stated against the expiry the beat set rather than against the year the caller
	// wrote, so a live lease whose window the caller widened still reads as the window
	// the beat bought.
	if !fresh.ExpiresAt.Equal(wantExpiry) {
		t.Errorf("LiveFor() reports ExpiresAt %v after the caller mutated a returned copy, want %v: "+
			"the lease carries the expiry its own beat bought", fresh.ExpiresAt, wantExpiry)
	}
	// The same non-extension asked as the question a relay actually asks instead of
	// as a field comparison: at the expiry the lease's own beat bought, the registry
	// must report it not live, so the caller's year is worth nothing to anyone reading
	// it later. This is the tail of tailscale#3297 -- a lease kept alive without a
	// beat -- and it is the one thing a caller could have done to the registry by
	// holding a shared *Lease.
	if _, liveAtExpiry, err := m.LiveFor(t.Context(), deviceID, wantExpiry); err != nil {
		t.Fatalf("LiveFor(%v) = %v, want a nil error", wantExpiry, err)
	} else if liveAtExpiry {
		t.Errorf("LiveFor(%v) reports dev_1 live, want not live: the caller extended its own "+
			"returned copy by a year and the lease outlived the expiry its beat bought, which "+
			"is a lease extended without a beat", wantExpiry)
	}

	// Live's copies are copies for the same reason.
	listed, err := m.Live(t.Context(), "usr_1", now)
	if err != nil {
		t.Fatalf("Live() = %v, want a nil error", err)
	}
	if len(listed) != 1 {
		t.Fatalf("Live() returned %d leases, want 1", len(listed))
	}
	listed[0].Name = "also mutated"
	// Read back, for the same reason the three writes above are: this test claims the
	// registry is unreachable through what Live handed out, and the claim is only worth
	// making if the value in hand really is a Lease the caller can write to.
	if listed[0].Name != "also mutated" {
		t.Fatalf("mutating a Lease Live returned did not take effect on it: %+v, want Name %q",
			listed[0], "also mutated")
	}
	again, err := m.Live(t.Context(), "usr_1", now)
	if err != nil {
		t.Fatalf("Live() = %v, want a nil error", err)
	}
	if again[0].Name != "original" {
		t.Errorf("Live() reports Name %q after a caller mutated its result, want %q",
			again[0].Name, "original")
	}
}

// TestRunRefusesANonPositiveTTL is the fail-open guard stated as a test.
//
// A registry that never sweeps does not fail closed, it fails STALE: every expired
// lease stays in the map forever and the registry keeps reporting devices that
// stopped beating. ratelimit.Memory.Run reads a zero interval as "budget disabled, so
// there is nothing to sweep", and that reading is correct there and WRONG here -- a
// zero sweep period alongside a live registry has no benign reading at all -- so Run
// refuses it at the door rather than inheriting the shape.
//
// No goroutine is started on this path, so there is nothing to join and no sleep
// involved: the error comes back synchronously.
func TestRunRefusesANonPositiveTTL(t *testing.T) {
	cases := []struct {
		name string
		ttl  time.Duration
	}{
		{"a zero TTL sweeps never, which is the fail-open", 0},
		{"a negative TTL is worse than zero and is refused the same way", -time.Minute},
		{"the negative duration floor", time.Duration(-9223372036854775808)},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := New()

			err := m.Run(t.Context(), tc.ttl)
			if err == nil {
				t.Fatalf("Run() with a TTL of %v = nil, want an error: a registry that never sweeps "+
					"keeps every expired lease forever", tc.ttl)
			}
			// The refusal is its own error, not ctx.Err(): Run reports
			// context.Canceled on the path where a sweeper actually ran and was
			// stopped, so an error that IS context.Canceled here would mean the
			// guard did not fire and the goroutine started anyway.
			if errors.Is(err, context.Canceled) {
				t.Errorf("Run() with a TTL of %v = %v, which is what a joined sweeper returns: the "+
					"non-positive TTL guard did not fire", tc.ttl, err)
			}
			if err.Error() == "" {
				t.Errorf("Run() returned an error with no message")
			}
		})
	}
}

// TestStartRefusesANilRegistry covers the package-level entry point's guard. Start is
// a delegation to (*Memory).Run, so the only thing it adds is refusing a registry it
// was handed nothing to sweep -- a nil *Memory would otherwise reach Run and panic on
// the first map access in a goroutine nothing recovers.
func TestStartRefusesANilRegistry(t *testing.T) {
	if err := Start(t.Context(), nil, defaultTTL); err == nil {
		t.Errorf("Start() with a nil registry = nil, want an error")
	}
}

// TestRegistryMethodsAreSafeUnderConcurrentUse drives the mutex the type exists to
// hold. Beats, reads and sweeps run at once against one registry: the assertion is
// not a particular value but that -race sees nothing, which is what makes the type
// usable from every request goroutine internal/server's Controllers run in and from
// the sweeper goroutine at the same time.
//
// It carries no sleep. Every goroutine is waited on through a WaitGroup, so the test
// finishes when the work does rather than after a guess at how long it takes.
func TestRegistryMethodsAreSafeUnderConcurrentUse(t *testing.T) {
	now := testNow
	m := New()

	const (
		writers = 8
		devices = 12
	)

	var wg sync.WaitGroup
	for w := range writers {
		wg.Add(1)
		go func(w int) {
			defer wg.Done()
			// Formatted rather than built out of runes: string(rune(...)) is a
			// legal conversion and nobody reading it should have to work out what
			// it produces.
			userID := fmt.Sprintf("usr_%d", w%2)
			for i := range devices {
				id := fmt.Sprintf("dev_%d_%d", w%2, i%devices)
				if _, err := m.Beat(t.Context(), id, userID, "target", "", now, defaultTTL); err != nil {
					t.Errorf("Beat(%q) = %v, want a nil error", id, err)
					return
				}
				if _, _, err := m.LiveFor(t.Context(), id, now); err != nil {
					t.Errorf("LiveFor(%q) = %v, want a nil error", id, err)
					return
				}
				if _, err := m.Live(t.Context(), userID, now); err != nil {
					t.Errorf("Live() = %v, want a nil error", err)
					return
				}
				// A sweep interleaved with beats is the race that matters: it
				// deletes from the map while another goroutine may be inserting.
				m.Sweep(now)
			}
		}(w)
	}
	wg.Wait()

	// The registry is still readable and still ordered after all of that.
	live, err := m.Live(t.Context(), "usr_a", now)
	if err != nil {
		t.Fatalf("Live() = %v, want a nil error", err)
	}
	for i := range live {
		if i > 0 && live[i-1].Name > live[i].Name {
			t.Fatalf("Live() is out of order after concurrent use: %q precedes %q",
				live[i-1].Name, live[i].Name)
		}
	}
}
