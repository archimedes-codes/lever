// Package presence holds lever's in-memory record of which Devices are reachable.
//
// A presence lease is a claim about the FUTURE: "there is recent evidence this
// Target is alive, and that evidence stops being evidence at this instant." It is
// never a record of the past. A `connected` boolean breaks the first time a client
// disappears without disconnecting, and a Postgres `last_seen_at` stamp does the
// same for the same reason -- both try to answer a question the evidence cannot
// answer. So this package has no `connected` field, no `last_seen_at` write and no
// database of any kind, and none of the three may be added later without
// re-deriving that decision.
//
// "Reachable" means "there is recent evidence", never "proof of absence": a Target
// whose process died looks identical to one whose battery ran out until the lease
// expires. That is not a defect to engineer away, it is the honest shape of the
// fact, and what makes it usable is that the window is BOUNDED AND STATED rather
// than hoped for -- MQTT's rule is 1.5x the keepalive interval, so a 30 s beat
// declares a Target gone in at most 45 s.
//
// TCP keepalive is NOT the mechanism, which is worth recording because it is the
// obvious-looking one. RFC 1122 section 4.2.3.6 requires it default to OFF with an
// interval "no less than two hours", and all three OSes implement exactly that
// (Linux tcp_keepalive_time=7200, macOS keepidle=7200000, Windows KeepAliveTime 2h);
// it probes only idle connections, and it proves the KERNEL is alive, not the peer's
// application. Application ping/pong is the mechanism.
//
// THE WRITER RULE, WHICH IS THE REASON THIS PACKAGE HOLDS NO AUTHORISATION CACHE.
// A lease is written only by the authenticated request that carries the beat, and
// never removed by anything but expiry. Tailscale's keep-alive loop bumps LastSeen
// for a device that had been removed (tailscale#3297, maintainer: "the keep-alive
// loop in control bumps LastSeen unconditionally right now"), and
// docs/research/device-management-list-and-revoke.md draws the inference this
// package is built on: a `last_seen_at` whose writer is anything other than the
// authenticated request itself will lie in exactly the way that card cares about.
// The sweeper is safe for the same reason it evicts: its writer is nobody's, it
// only ever REMOVES.
//
// A LEAF, ON PURPOSE, AND STDLIB-ONLY. Both internal/server's device Controllers
// and internal/web's devices page read this, and ARCHITECTURE.md forbids either
// importing the other -- `internal/web` "never names internal/store, internal/auth
// or internal/server", and "internal/server does not import internal/web". So the
// registry a page and a handler can both hold has to live outside both. Every
// import below is the standard library, which is what keeps lever's
// direct-dependency count at four the way internal/settings' and internal/sync's
// did: the TTL arrives as a Beat argument rather than from internal/config, so a
// leaf stays a leaf in both directions.
package presence

import (
	"context"
	"time"
)

const (
	// TLSSPKIPinSize is the decoded length of a SHA-256 SubjectPublicKeyInfo
	// digest: 32 bytes. A nil slice means the Target published no pin.
	TLSSPKIPinSize = 32
)

// Lease is one Device's claim to be reachable.
//
// It carries seven fields and deliberately does NOT carry an online flag or a
// "last seen" timestamp: a lease is a claim about the future, and both of the other
// two would be a claim about the past that this package's whole subject forbids.
type Lease struct {
	// DeviceID is the devices.id primary key, and it is the registry's key. A
	// lease is keyed by DeviceID alone and by nothing else, so a device that is
	// re-paired to a different user cannot inherit the previous owner's lease.
	DeviceID string
	// UserID is the owning user's id, carried so a lookup is scoped without a
	// second read. The devices page lists one user's Targets; a control relay
	// checks that the device it is about to forward to is still that user's.
	//
	// This is a COPY OF THE OWNER, recorded for scoping a read, and it is not an
	// authorisation cache. The lease is rewritten on every beat from that beat's
	// authenticated request, so a removed device cannot keep refreshing itself the
	// way tailscale#3297's did: the beat that would refresh it is the beat that
	// would have to be authenticated, and an authenticated request cannot ask for
	// a device that no longer exists.
	UserID string
	// Name is the device name, copied at Beat time for the devices page. Copied
	// rather than looked up because the page has no store of its own: ARCHITECTURE.md
	// gives internal/web no path to internal/store, so whatever the page renders has
	// to ride in on the lease. A rename is therefore visible at the next beat, not
	// instantly, and that lag is the trade for the page having no database.
	Name string
	// ExpiresAt is when this lease stops being evidence. Never a "last seen"
	// timestamp: a lease is a claim about the future, not a record of the past.
	ExpiresAt time.Time
	// Will is what the Target declared its disappearance means, applied on
	// expiry rather than guessed. The vocabulary is MQTT's Last Will, and the point
	// of carrying it is that lever never has to infer what a sudden absence meant:
	// the device said so in advance, while it was still reachable.
	Will string
	// TLSSPKIPin is the versioned SHA-256 digest of the Target's TLS
	// SubjectPublicKeyInfo. It is the raw 32-byte digest, not the JSON wire
	// string: internal/presence is a stdlib-only leaf and the registry stores
	// what the authenticated beat handler validated. A nil slice means the
	// Target published no pin. The slice is DEFENSIVELY COPIED on the way in
	// and on the way out, like LANAddrs, so a caller cannot reach registry
	// state through a lease it was handed.
	//
	// Presence of this field is a transport security assertion made by the
	// Target, not a credential and not proof that a Controller used it. A
	// Controller that supports TLS must enforce it during the handshake and
	// must refuse a missing or mismatched pin rather than fall back to
	// plaintext.
	TLSSPKIPin []byte

	// LANAddrs are the Target's own host:port hints for a LAN-direct data path,
	// declared at beat time. They are OPTIONAL and may be empty: the LAN tier is
	// an optimisation that may silently not happen (docs/research/remote-control-design.md),
	// and a lease without hints reads exactly like one whose Target did not declare
	// any. The slice is DEFENSIVELY COPIED on the way in and on the way out, so a
	// caller cannot reach registry state through a lease it was handed.
	//
	// The values are validated at the beat handler, not here: internal/presence is
	// a stdlib-only leaf and the validation rule (RFC1918 IPv4, IPv6 link-local
	// fe80::/10, IPv6 ULA fd00::/8) is a wire policy that belongs to the handler
	// that receives the beat. The registry stores what it is given and copies it.
	LANAddrs []string
}

// Registry is the presence seam. Run is deliberately NOT on it -- the same
// choice internal/ratelimit's Limiter makes, because internal/server's Deps
// slot needs only the read methods and cmd/lever owns the goroutine.
//
// Every method takes `now` as an argument rather than reading time.Now(), for the
// reason ratelimit.Limiter.Allow documents: it makes the decision a pure function
// of (state, now), so the tests drive a value instead of sleeping and no fake clock
// is needed. "The difference between a test that proves eviction and one that
// sleeps."
type Registry interface {
	// Beat records or refreshes a lease, returning the new ExpiresAt.
	//
	// ttl is the caller's to supply, not this package's to read: it is the Target's
	// own heartbeat period plus the detection window the operator agreed to, and
	// taking it as an argument is what keeps the package from importing
	// internal/config. A zero or negative ttl is not an error and is not clamped --
	// it records a lease that is already expired, which reads as "not reachable"
	// and is the honest answer for a beat that carries no time. See Memory.Beat.
	//
	// tlsSPKIPin is the Target's raw SHA-256 SubjectPublicKeyInfo digest, copied
	// into the lease. It may be nil for a pre-pin client. The caller validates
	// and decodes the wire value; the registry stores and copies the bytes.
	// lanAddrs are the Target's LAN-direct host:port hints, copied into the lease.
	// They may be empty. The caller validates them; the registry copies the slice
	// so a caller cannot reach registry state through it.
	Beat(ctx context.Context, deviceID, userID, name, will string, tlsSPKIPin []byte, lanAddrs []string, now time.Time, ttl time.Duration) (time.Time, error)
	// Release drops a lease immediately, for a graceful goodbye.
	//
	// This is the ONLY path in the package that removes a lease on someone's
	// instruction, and it is safe precisely because removal is the direction that
	// cannot lie: dropping a lease makes a Target look less reachable than it may
	// be, which is the direction a page can afford to be wrong in. An unknown
	// deviceID is not an error -- the goodbye for a lease that already expired
	// succeeded in every way that matters.
	Release(ctx context.Context, deviceID string, now time.Time) error
	// Live returns the leases owned by userID that have not expired at now.
	//
	// The user filter is applied in Go rather than in SQL, which is a consequence
	// of there being no SQL here: the map is keyed by DeviceID and UserID is a
	// field on the value. Results are sorted by Name so the devices page does not
	// reorder between renders -- map iteration order is randomised, and a list that
	// shuffles itself on every refresh is a page that looks broken.
	Live(ctx context.Context, userID string, now time.Time) ([]Lease, error)
	// LiveFor returns the one lease for deviceID, and reports whether it is
	// live. It is the check a command relay makes before forwarding.
	//
	// The bool is the whole of the control, and its second word matters as much as
	// its first: false means "no recent evidence", never "this device is gone". A
	// relay that read false as absence would be guessing, which is what the lease
	// exists to avoid.
	LiveFor(ctx context.Context, deviceID string, now time.Time) (Lease, bool, error)
	// Sweep drops expired leases and returns how many it evicted.
	//
	// It takes no context because it writes nothing and decides nothing: a sweeper's
	// writer is nobody's, it only ever removes, and a caller whose context is already
	// done should not turn that into "the expired leases stayed".
	Sweep(now time.Time) int
}
