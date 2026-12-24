// Package server — the beat and release control-presence routes.
//
// The beat writes a lease and the release drops it. The relist lives in
// handlers_control_targets.go: it is a separate read subject with its own
// owner-scoping, truncation and pin-distribution rules.
//
// THE SHARED REQUEST PLUMBING IS NOT HERE EITHER, in handlers_control_request.go: the
// bounded body decoder, the shared ?limit= parser, the body-failure status mapper and
// the log scrubber. The beat and release own the will vocabulary and wire types
// below; the relist's ceiling and controlTargetsLimit live in
// handlers_control_targets.go. It CALLS the shared parser rather than restating
// it, so the three rules are written once in the tree and not twice.
//
// THE BEAT IS A LAST WILL AND THAT IS THE FEATURE, not a field. A `connected`
// boolean breaks the first time a client disappears without disconnecting — the
// failure mode internal/presence's header names, and the reason the package has no
// such field. MQTT's Last Will and Testament is the answer: the Target declares,
// WHILE IT IS STILL REACHABLE, what its disappearance means, and lever applies that
// on lease expiry rather than guessing it later. The vocabulary is closed and it
// holds three words — `offline`, `busy`, `shutdown` — because a will nobody has to
// interpret is worth less than one that says which of a few things happened.
//
// THE LEASE IS KEYED ON THE DEVICE THAT SENT THE BEAT AND NOT ON ANY ID IN THE
// BODY, and the beat body carries no device id at all. A beat that tried to name one
// is refused by the DECODER rather than by a check, because controlBeatRequest
// declares no such field and DisallowUnknownFields makes an unknown key a 400 — the
// rule is STRUCTURAL here, held by the body's shape rather than by a branch a future
// edit could delete. The argument is internal/presence's WRITER RULE read from the
// handler side: a lease is written only by the authenticated request that carries the
// beat, and a beat that could name another device would make the writer anyone, which
// is tailscale#3297 wearing a body field.
//
// The same holds for the release, which takes no body at all: the only party who may
// end a lease on instruction is the party holding it.
//
// WHAT THIS FILE DOES NOT DO, settled rather than omitted:
//
//   - No sweeper. Expired leases are dropped by presence.Registry.Sweep, whose
//     goroutine cmd/lever owns and joins; a sweeper started in internal/server
//     would outlive the registry it swept (ARCHITECTURE.md, "Seams left open on
//     purpose").
//   - No per-route deadline. LEVER_CLAIM_TIMEOUT exists for the one route an
//     unauthenticated client can reach; the beat and release sit behind a device
//     token and hold no database round trip of their own — the lease lives in memory.
//   - No will-applied-on-expiry callback. Applying the will is a reader's job: the
//     will rides on the lease and `GET /v1/control/targets` hands it back, so a
//     client that missed the expiry still learns what the Target declared. Wiring
//     it to an action is a card with a Target to act on.
package server

import (
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
)

// The Last Will's CLOSED vocabulary, and the point of the closure is that lever
// never has to interpret prose.
//
// Three members, and the count is MQTT's rather than lever's: the design's Last Will
// paragraph is "a Target declares … what its disappearance means — offline, with a
// reason", and the three words below are the smallest set in which "with a reason"
// says something a client can act on. `offline` is "this Target is merely away",
// `busy` is "it is here and it is not free", and `shutdown` is "it is going away and
// will not be back". A free-text will would push the interpretation onto whoever
// reads the lease, which is exactly the guessing the will exists to avoid.
const (
	// controlWillOffline is the default meaning: the Target is away and there is
	// no reason to think it will not return.
	controlWillOffline = "offline"
	// controlWillBusy says the Target is reachable but occupied, which is a
	// different fact from absent and is the one a Controller most needs before it
	// offers a prompt.
	controlWillBusy = "busy"
	// controlWillShutdown says the Target is shutting down, so its absence is
	// permanent and no beat is coming.
	controlWillShutdown = "shutdown"
)

// controlWillIsVocabulary reports whether will is one of the three members.
//
// It compares the three fixed literals and NOTHING ELSE — no trimming, no
// case-folding, no fallback. An absent will is refused by the handler before it
// reaches this, so a beat cannot land a lease whose will is "" and then be read
// back as a Target that declared nothing.
func controlWillIsVocabulary(will string) bool {
	switch will {
	case controlWillOffline, controlWillBusy, controlWillShutdown:
		return true
	default:
		return false
	}
}

// The presence routes' client-visible messages. Four are here and the four the shared
// decode plumbing answers with are in handlers_control_request.go, beside the failures
// they describe.
//
// Every one is a fixed literal here and NEVER a wrapped error's text, per
// respond.go's contract. There are four and each names a different fact, on the
// ground handlers_sync.go's message block states for its own four: two facts sharing
// one message is one message an operator cannot read.
const (
	// controlUnavailableMessage answers a nil control surface. ONE constant for every
	// control route in the package — these three, the command route and the audit read —
	// and the reason it is shared rather than duplicated per route is that it is ONE
	// deployment fact — there is no control surface here — and it is the same fact
	// wherever it is reported.
	controlUnavailableMessage = "control is unavailable: no control surface is configured"
	// controlUnauthenticatedMessage answers a request that reached a handler with
	// no device in its context. DEFENSIVE and unreachable through the router,
	// exactly as devicesUnauthenticatedMessage and notifyUnauthenticatedMessage
	// are: RequireDeviceToken guarantees a device on every route in the group. The
	// branch earns its lines because a handler that proceeded with a zero Device{}
	// would write a lease for the empty device id.
	controlUnauthenticatedMessage = "a device token is required"
	// controlWillRequiredMessage answers a beat with no will, or with one outside
	// the three-member vocabulary. ONE message for both arms, on
	// notifyMalformedMessage's stated rule, and it is worth being explicit that
	// the vocabulary is named in the MESSAGE: a client sending `idle` needs to know
	// it is outside a closed set, and "the will is required" alone would read as
	// though any string were welcome.
	controlWillRequiredMessage = `the beat must carry a "will" of "offline", "busy" or "shutdown"`
)

// controlBeatRequest is the beat's body, and it carries the will, the optional
// versioned TLS pin and the optional LAN hints — and NOTHING ELSE.
//
// There is no `device_id`, no `name` and no `ttl`, and each absence is a decision:
//
//   - `device_id` is absent because the lease is keyed on the AUTHENTICATED device
//     (see the file header). A body field naming a device would make the writer
//     anyone.
//   - `name` is absent because the lease takes the name from
//     auth.Device.Name, which the middleware resolved from the device's own row.
//     A client-supplied name would let a Target render itself under a label its
//     owner never chose, and presence.Lease.Name's doc already accepts the opposite
//     lag — a rename shows at the next beat — as the price of the page having no
//     database.
//   - `ttl` is absent because the detection window is the DEPLOYMENT's, not the
//     Target's: it is LEVER_PRESENCE_TTL, carried in on ControlDeps.PresenceTTL, and
//     a Target dictating its own expiry could lengthen its lease by claiming to be
//     more alive than it is.
//
// DisallowUnknownFields is what makes these a 400 rather than a hint.
type controlBeatRequest struct {
	// Will is what this Target's disappearance means, and it must be one of the
	// three controlWill* members.
	Will string `json:"will"`
	// TLSSPKIPin is the optional versioned SHA-256 SPKI pin. The custom decoder
	// accepts only the exact versioned wire format and stores its raw digest on
	// the lease; the string itself is never treated as a credential.
	TLSSPKIPin controlTLSSPKIPin `json:"tls_spki_pin_sha256,omitempty"`
	// LANAddrs are the Target's own host:port hints for a LAN-direct data path,
	// OPTIONAL. Each entry must be a valid host:port whose port is numeric and in
	// 1..65535 and whose host is an RFC1918 IPv4 address, an IPv6 link-local address
	// in fe80::/10, or an IPv6 ULA in fd00::/8. At most 8 entries, each at most 64
	// bytes. Public addresses, loopback-only addresses, IPv4 link-local
	// (169.254/16) and malformed values are refused with 400. The slice is validated
	// here, not in internal/presence, because the package is a stdlib-only leaf and
	// this is a wire policy.
	LANAddrs []string `json:"lan_addrs,omitempty"`
}

// controlLANAddrsMax is the most LAN hints one beat may carry.
//
// EIGHT, and it is a bound rather than a measurement: a Target on one subnet has
// one or two addresses, and eight covers a multi-homed host without letting a
// beat body carry an unbounded list. The body is already bounded at
// maxControlBodyBytes (512), so the count bound is the one that keeps the lease
// small.
const controlLANAddrsMax = 8

// controlLANAddrMaxBytes is the most bytes one LAN hint may carry.
//
// SIXTY-FOUR, which is generous for a host:port (an IPv6 address with brackets
// and a port is at most 55 characters) and bounds the lease's memory without
// refusing a legitimate value.
const controlLANAddrMaxBytes = 64

// controlLANAddrRequiredMessage answers a beat whose lan_addrs entry is malformed,
// has a missing, non-numeric, or out-of-range port, is oversized, or is not a
// private address the LAN tier can use.
//
// ONE message for the whole class, on controlWillRequiredMessage's stated rule:
// the vocabulary is named in the MESSAGE so a client sending a public address
// knows it is outside what the LAN tier accepts, rather than being told only that
// the value was invalid.
const controlLANAddrRequiredMessage = `each "lan_addrs" entry must be a host:port with a numeric port in 1..65535 on an RFC1918 IPv4, ` +
	`IPv6 link-local (fe80::/10) or IPv6 ULA (fd00::/8) address, at most 8 entries of at most 64 bytes`

// controlBeatResponse is what the beat answers: the expiry the lease now carries.
//
// Returning it is the point — the Target learns HOW LONG IT HAS, so it can schedule
// its next beat inside the window instead of guessing one. It is a claim about the
// future and it is the only number a beat owes its sender.
type controlBeatResponse struct {
	// ExpiresAt is when the lease stops being evidence, RFC 3339. The Target's own
	// clock may disagree by the width of one round trip, and a beat that lands after
	// this instant is late regardless.
	ExpiresAt time.Time `json:"expires_at"`
	// Will is the will as recorded, echoed so a Target can check the lease says
	// what it meant to say rather than assuming the write landed.
	Will string `json:"will"`
}

// controlLANLinkLocalPrefix and controlLANUniqueLocalPrefix are the two IPv6
// ranges the LAN-direct tier accepts. Parsing them once at package load keeps
// validation independent of string parsing on every beat; the prefixes are
// constants by construction, so the MustParse panic is unreachable.
var (
	controlLANLinkLocalPrefix   = netip.MustParsePrefix("fe80::/10")
	controlLANUniqueLocalPrefix = netip.MustParsePrefix("fd00::/8")
)

// controlLANAddrsValid validates the beat's LAN hints against the LAN tier's
// address policy and reports whether every entry is acceptable.
//
// THE POLICY, from docs/research/remote-control-design.md's LAN-direct tier:
// IPv4 RFC 1918 host candidates; IPv6 link-local fe80::/10 (routers must not
// forward it, which is a feature here); IPv6 ULA fd00::/8 for a routed single
// site. Do NOT build on IPv4 link-local 169.254/16 — RFC 3927 restricts it to
// where stable addresses are unavailable. Public addresses are refused because
// a LAN-direct path is only meaningful on a private network, and loopback-only
// addresses are refused because a Target advertising 127.0.0.1 is advertising
// a path that cannot reach another machine.
//
// Each entry must be a valid host:port (net.SplitHostPort), at most
// controlLANAddrMaxBytes bytes, and there may be at most controlLANAddrsMax
// entries. The port is not decorative: it must contain only ASCII digits and
// its numeric value must be in 1..65535. net.SplitHostPort can return a
// non-numeric port without an error (for example, "192.168.1.1:abc"), so the
// port is parsed and range-checked explicitly. Bracketed IPv6 values with
// trailing garbage, such as "[fd00::1]:evil:8080", are refused by the split or
// the port check. The host is parsed with netip.ParseAddr and checked against
// the three allowed ranges.
func controlLANAddrsValid(addrs []string) bool {
	if len(addrs) > controlLANAddrsMax {
		return false
	}
	for _, addr := range addrs {
		if len(addr) == 0 || len(addr) > controlLANAddrMaxBytes {
			return false
		}
		host, portText, err := net.SplitHostPort(addr)
		if err != nil {
			return false
		}
		if !controlLANPortValid(portText) {
			return false
		}
		ip, err := netip.ParseAddr(host)
		if err != nil {
			return false
		}
		if !controlLANAddrAllowed(ip) {
			return false
		}
	}
	return true
}

// controlLANPortValid reports whether portText is a decimal TCP port in the
// range 1..65535. Splitting a host:port validates its shape but not its port:
// SplitHostPort returns ":abc" and similar values without an error, so this
// helper is the wire policy's numeric half.
func controlLANPortValid(portText string) bool {
	if portText == "" {
		return false
	}
	for _, r := range portText {
		if r < '0' || r > '9' {
			return false
		}
	}
	port, err := strconv.Atoi(portText)
	return err == nil && port >= 1 && port <= 65535
}

// controlLANAddrAllowed reports whether ip is one of the three address ranges the
// LAN-direct tier may use.
//
// RFC1918 IPv4 is 10.0.0.0/8, 172.16.0.0/12 and 192.168.0.0/16. IPv6 link-local
// is fe80::/10. IPv6 ULA is fd00::/8. Loopback (127.0.0.0/8, ::1), IPv4
// link-local (169.254.0.0/16), unspecified (0.0.0.0, ::) and every public address
// are refused.
func controlLANAddrAllowed(ip netip.Addr) bool {
	if ip.Is4() {
		// RFC1918 only. netip's IsPrivate covers exactly 10/8, 172.16/12 and
		// 192.168/16, and IsLinkLocalUnicast would also admit 169.254/16, which
		// the design explicitly refuses.
		return ip.IsPrivate()
	}
	// IPv6: link-local fe80::/10 or ULA fd00::/8.
	if ip.Is6() {
		return controlLANLinkLocalPrefix.Contains(ip) || controlLANUniqueLocalPrefix.Contains(ip)
	}
	return false
}

// handleControlBeat answers POST /v1/control/beat: refresh this device's lease and
// say how long it now lasts.
//
// THE DEGRADE ORDER IS THE TREE'S AND IT IS STATEMENT ORDERED: nil control surface
// first, then the defensive 401, then the self check, then the will, then the body.
// A body is not read before the device is known, so a caller cannot make lever parse
// a payload it is going to refuse.
//
// THE NAME IS THE CALLER'S OWN, from auth.Device.Name rather than from the body, and
// the writer is this request: presence.Registry.Beat is the only write, its argument
// list is the authenticated device's id and owner, and nothing here can be
// re-pointed at another device.
func (s *Server) handleControlBeat(w http.ResponseWriter, r *http.Request) {
	// First statement, before any body is read: a deployment with no control
	// surface must not spend a request's worth of parsing to answer 503. Deps.Control
	// is a VALUE, so the absence answer is controlReady's and not a nil comparison.
	if !s.deps.Control.controlReady() {
		respondError(w, http.StatusServiceUnavailable, controlUnavailableMessage)
		return
	}

	device, ok := auth.DeviceFrom(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, controlUnauthenticatedMessage)
		return
	}

	var req controlBeatRequest
	// THE BOUND IS THE SAME maxControlBodyBytes used by decodeControlBody. The
	// beat decoder only adds the pin-specific oversized-value classification.
	if err := decodeControlBeatBody(r.Body, &req); err != nil {
		respondControlDecodeError(w, err)
		return
	}

	if !controlWillIsVocabulary(req.Will) {
		respondError(w, http.StatusBadRequest, controlWillRequiredMessage)
		return
	}

	// THE LAN HINTS ARE VALIDATED HERE AND NOT IN internal/presence, on the
	// package's leaf rule: the registry stores what it is given and copies it,
	// and the address policy is a wire decision that belongs to the handler that
	// receives the beat. A malformed, oversized, public or loopback-only hint is
	// a 400 and writes no lease.
	if !controlLANAddrsValid(req.LANAddrs) {
		respondError(w, http.StatusBadRequest, controlLANAddrRequiredMessage)
		return
	}

	// A production deployment may distribute a pin only over an authenticated
	// HTTPS channel. Old clients that omit the field remain accepted; this is
	// not permission for a TLS-capable Controller to fall back to plaintext.
	if req.TLSSPKIPin.Present && !s.controlPinDistributionSecure(r) {
		respondError(w, http.StatusBadRequest, controlTLSRequiredMessage)
		return
	}

	// THE TTL IS READ OFF THE COLLABORATOR SET, and that one line is the difference
	// between LEVER_PRESENCE_TTL being a live key and being a parsed-and-rendered
	// decoration: s.deps.Control.PresenceTTL is cfg.PresenceTTL, and the resolver
	// falls back to 45 s only for a hand-built set that carries a zero.
	expiresAt, err := s.deps.Control.Presence.Beat(r.Context(), device.ID, device.UserID,
		device.Name, req.Will, req.TLSSPKIPin.Digest, req.LANAddrs, time.Now(), s.deps.Control.controlPresenceTTL())
	if err != nil {
		// presence.Registry has exactly one error a real call can return — the
		// request context's, checked before the map is touched — so every arm here
		// is a cancelled client. It is still not swallowed: a beat that failed to
		// land has NO lease behind it, and answering 200 would be a claim the
		// registry cannot support.
		s.logger.Error("control: beat failed", "error", errLogControlFailed(err),
			"device_id", device.ID, "device_name", device.Name)
		respondError(w, http.StatusInternalServerError, controlInternalMessage)
		return
	}

	respondJSON(w, http.StatusOK, controlBeatResponse{ExpiresAt: expiresAt, Will: req.Will})
}

// handleControlRelease answers POST /v1/control/release with 204: this device says
// goodbye, and its lease is gone.
//
// THE GOODBYE IS FOR THE SENDER'S OWN LEASE AND NOT FOR A TARGET IN THE BODY. A
// release naming another device would be a way to make someone else look away
// without being them, and it is the same writer rule the beat enforces read from
// the removal side: the only party who may end a lease on instruction is the party
// holding it.
//
// 204 and NO BODY, and no message constant: there is nothing for a client to parse.
// An unknown device is not an error either — presence.Registry.Release documents
// that the goodbye for a lease that already expired "succeeded in every way that
// matters" — so there is no 404 arm to write, and writing one would let a caller
// learn whether a device had recently beaten.
func (s *Server) handleControlRelease(w http.ResponseWriter, r *http.Request) {
	if !s.deps.Control.controlReady() {
		respondError(w, http.StatusServiceUnavailable, controlUnavailableMessage)
		return
	}

	device, ok := auth.DeviceFrom(r.Context())
	if !ok {
		respondError(w, http.StatusUnauthorized, controlUnauthenticatedMessage)
		return
	}

	if err := s.deps.Control.Presence.Release(r.Context(), device.ID, time.Now()); err != nil {
		s.logger.Error("control: release failed", "error", errLogControlFailed(err),
			"device_id", device.ID, "device_name", device.Name)
		respondError(w, http.StatusInternalServerError, controlInternalMessage)
		return
	}

	respondJSON(w, http.StatusNoContent, nil)
}
