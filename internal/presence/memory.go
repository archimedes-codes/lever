package presence

import (
	"context"
	"sort"
	"sync"
	"time"
)

// Memory is Registry: one lease per device, held in a map behind a mutex. It is
// safe for concurrent use.
//
// Each entry is a *Lease, and that is a CHOICE rather than a necessity -- Lease
// holds no lock, so govet's copylocks would not object to a value here the way it
// objects to ratelimit.Memory holding a rate.Limiter by value. The pointer is what
// keeps a lease handed out from being a second handle on registry state: Live and
// LiveFor both copy the value on the way out, and a reader checking that
// guarantee can see in one place that the map holds pointers and the reads dereference
// them.
//
// Per entry the *Lease is about 136 bytes -- DeviceID, UserID and Name are three
// strings at 16 bytes each for pointer plus length, ExpiresAt is another 24,
// and TLSSPKIPin and LANAddrs are two slice headers. The exact size is not a
// contract; the bounded device count and Sweep, not a per-lease size cap, keep
// this registry affordable.
type Memory struct {
	mu     sync.Mutex
	leases map[string]*Lease
}

// New builds an empty registry.
//
// It takes no TTL and no clock on purpose. The TTL is a Beat argument so the
// package never has to import internal/config and stays a leaf, and the clock is
// a `now` parameter on every method so the tests drive a value instead of sleeping.
func New() *Memory {
	return &Memory{
		leases: make(map[string]*Lease),
	}
}

// Beat records or refreshes the lease for deviceID at now, extending it by ttl and
// returning the new ExpiresAt. See Registry.Beat for the interface contract.
//
// A refresh rewrites ALL SEVEN fields rather than only ExpiresAt, and that is
// load-bearing rather than a convenience: the beat IS the authenticated request, so
// a refresh carries the current owner, the current name, the current TLS pin and the
// current LAN hints, and the registry cannot drift away from devices. A lease whose
// owner was rewritten underneath it is the tailscale#3297 failure this package exists
// to refuse.
//
// tlsSPKIPin and lanAddrs are COPIED into the lease on the way in, so the caller's
// slices cannot be mutated into registry state after the beat returns. A nil or empty
// value records a lease with no pin or LAN hints, which reads exactly like a Target
// that declared none.
//
// A zero or negative ttl is NOT clamped to a minimum and is not an error. It records
// a lease whose ExpiresAt is at or before now, so the device immediately reads as
// not reachable -- which is the honest answer for a beat that carries no time, and
// clamping it to some default would be this package inventing a detection window
// nobody asked for. It does not panic, and it does not fail open.
func (m *Memory) Beat(ctx context.Context, deviceID, userID, name, will string, tlsSPKIPin []byte, lanAddrs []string, now time.Time, ttl time.Duration) (time.Time, error) {
	// Checked before the map is touched, so a beat whose context is already dead
	// writes nothing: a request that is already over must not leave a lease behind.
	if err := ctx.Err(); err != nil {
		return time.Time{}, err
	}

	l := &Lease{
		DeviceID:  deviceID,
		UserID:    userID,
		Name:      name,
		ExpiresAt: now.Add(ttl),
		Will:      will,
		// BOTH SLICES ARE COPIED: a lease handed out from Live or LiveFor must
		// not share a backing array with the caller's slices, or a caller that
		// mutated its own value after the beat would be mutating registry state.
		TLSSPKIPin: append([]byte(nil), tlsSPKIPin...),
		LANAddrs:   append([]string(nil), lanAddrs...),
	}

	m.mu.Lock()
	m.leases[deviceID] = l
	m.mu.Unlock()

	// The value is returned rather than read back out of the map, so the expiry
	// this reports is the expiry this beat wrote and not a later beat's.
	return l.ExpiresAt, nil
}

// Release drops the lease for deviceID, if it has one. See Registry.Release for why
// an unknown device is not an error.
func (m *Memory) Release(ctx context.Context, deviceID string, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	m.mu.Lock()
	delete(m.leases, deviceID)
	m.mu.Unlock()

	return nil
}

// Live returns every live lease owned by userID at now, sorted by Name. See
// Registry.Live for the interface contract.
func (m *Memory) Live(ctx context.Context, userID string, now time.Time) ([]Lease, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// Copy out under the lock, then work outside it: the sort and the filtering
	// must not hold the mutex, which every beat and every sweeper is also waiting
	// on. This is internal/oidc/jwks.go's idiom -- a short critical section that
	// ends at the copy, and nothing that could block or allocate under it.
	m.mu.Lock()
	live := make([]Lease, 0, len(m.leases))
	for _, l := range m.leases {
		if l.UserID != userID {
			continue
		}
		if !l.isLiveAt(now) {
			continue
		}
		// THE COPY IS THE POINT: a lease handed out must not share its TLSSPKIPin
		// or LANAddrs backing arrays with registry state, or a caller that mutated
		// either slice would be mutating the registry.
		copied := *l
		copied.TLSSPKIPin = append([]byte(nil), l.TLSSPKIPin...)
		copied.LANAddrs = append([]string(nil), l.LANAddrs...)
		live = append(live, copied)
	}
	m.mu.Unlock()

	// Sorted by Name because the devices page renders this and map iteration order
	// is randomised: an unsorted list reshuffles itself on every refresh, which
	// reads as a page that cannot decide what it is showing. Name rather than
	// DeviceID because a page shows names, and a stable order is only visible to
	// whoever is reading it if the key it sorts by is the key it reads by.
	sort.Slice(live, func(i, j int) bool { return live[i].Name < live[j].Name })

	return live, nil
}

// LiveFor returns the lease for deviceID and whether it is live at now. See
// Registry.LiveFor for what the bool does NOT mean.
func (m *Memory) LiveFor(ctx context.Context, deviceID string, now time.Time) (Lease, bool, error) {
	if err := ctx.Err(); err != nil {
		return Lease{}, false, err
	}

	m.mu.Lock()
	l, ok := m.leases[deviceID]
	var out Lease
	if ok {
		// Copied out so the caller cannot reach registry state through the value,
		// and both slices are copied too: a caller that mutated its own value
		// after the beat would otherwise be mutating registry state.
		out = *l
		out.TLSSPKIPin = append([]byte(nil), l.TLSSPKIPin...)
		out.LANAddrs = append([]string(nil), l.LANAddrs...)
	}
	m.mu.Unlock()

	if !ok || !out.isLiveAt(now) {
		// The zero Lease with the bool false. A caller that ignores the bool gets
		// an empty lease rather than a stale one that happens to name a device.
		return Lease{}, false, nil
	}
	return out, true, nil
}

// Sweep drops every lease expired at now and returns how many it evicted.
//
// The comparison is strict -- a lease whose ExpiresAt IS now is still live, because
// "expires at" describes the last instant it covers, not the first it misses. That
// one nanosecond is also what keeps Sweep and LiveFor from disagreeing about a lease
// sitting exactly on its boundary: both call isLiveAt, so neither can be the one
// that says a boundary lease is gone.
//
// Sweep returns 0 and logs nothing when nothing expired. It holds no logger and
// this package logs nothing at all, so "logs nothing" is a property of the type
// rather than a branch to write: cmd/lever's sweepers apply the tree's
// `if deleted > 0` convention around the call and decide there what is worth
// reporting.
func (m *Memory) Sweep(now time.Time) int {
	m.mu.Lock()
	defer m.mu.Unlock()

	evicted := 0
	for id, l := range m.leases {
		if l.isLiveAt(now) {
			continue
		}
		delete(m.leases, id)
		evicted++
	}
	return evicted
}

// isLiveAt reports whether the lease is still evidence at the instant now.
//
// It is a method on *Lease rather than a comparison written at each call site,
// because Live, LiveFor and Sweep must never disagree about the boundary and the only
// way to guarantee that is to have exactly one of them.
func (l *Lease) isLiveAt(now time.Time) bool {
	return now.Before(l.ExpiresAt)
}
