// Package server — the three control-presence routes: the beat that carries a
// Target's Last Will, the goodbye, and the relist the push channel does not replace.
//
// THREE ROUTES AND WHY THEY ARE ONE FILE. All three are the lease's own surface:
// `POST /v1/control/beat` writes one, `POST /v1/control/release` drops one, and
// `GET /v1/control/targets` reads the ones a caller owns. Nothing else in the
// control vocabulary touches a lease, so the subject is one subject and the file is
// named for it. The command routes are a SECOND subject and live in
// handlers_control_commands.go, because reading a lease and dispatching a verb are
// different decisions about different collaborators.
//
// THE SHARED REQUEST PLUMBING IS NOT HERE EITHER, in handlers_control_request.go: the
// bounded body decoder, the shared ?limit= parser, the body-failure status mapper and
// the log scrubber. They are not the lease's subject and four route files reach them,
// and the file that split them out argues the seam there. What stays below is what the
// three routes own and no other route reads: the will's three words, their four wire
// types, and controlTargetsLimit — one of the two ?limit= callers, kept here because its
// ceiling and sign check are this route's policy. It CALLS the shared parser rather than
// restating it, so the three rules are written once in the tree and not twice.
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
// TARGETS IS THE RELIST PRIMITIVE, and the reason it exists outlives the
// amendment that made it necessary. ADR 0006 Decision 10 argued "no push channel"
// from a fact every surveyed system confirms: one that HAS a push channel also has
// a poll or relist fallback, because the channel's history is bounded — etcd
// compaction, and Kubernetes' `410 Gone` forcing a relist. ADR 0012 amended the
// first sentence (lever now has `/v1/control/stream`) and carried the other three
// forward, so the stream is ADDITIVE over this route and never a replacement for
// it. A client that reconnects, misses events, or simply wants the whole list reads
// this.
//
// WHAT THIS FILE DOES NOT DO, settled rather than omitted:
//
//   - No sweeper. Expired leases are dropped by presence.Registry.Sweep, whose
//     goroutine cmd/lever owns and joins; a sweeper started in internal/server
//     would outlive the registry it swept (ARCHITECTURE.md, "Seams left open on
//     purpose").
//   - No per-route deadline. LEVER_CLAIM_TIMEOUT exists for the one route an
//     unauthenticated client can reach; these three sit behind a device token and
//     hold no database round trip of their own — the lease lives in memory.
//   - No will-applied-on-expiry callback. Applying the will is a reader's job: the
//     will rides on the lease and `GET /v1/control/targets` hands it back, so a
//     client that missed the expiry still learns what the Target declared. Wiring
//     it to an action is a card with a Target to act on.
package server

import (
	"fmt"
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

// controlRecentTargetsMax is the most live leases one GET /v1/control/targets request may
// ask for, and the default is NOT here: absent takes controlDefaultLimit, the shared default
// that travels with the ?limit= parser in handlers_control_request.go, and this file's own
// default was a second spelling of 100 that no route ever read.
//
// The ceiling exists so `?limit=1000000` cannot make lever build a response no client
// reads, and it is 1000 against the audit route's 500 because the two bound different things —
// leases in memory against rows on a ledger. It is a constant and not a LEVER_ variable
// because no decision in this process reads it.
//
// THE LEASE TTL IS NOT LIKE IT, and the contrast is the reason this file no longer
// carries a TTL constant of its own. LEVER_PRESENCE_TTL IS live: the window that
// reaches presence.Registry.Beat is ControlDeps.controlPresenceTTL(), which cmd/lever
// fills from cfg.PresenceTTL and resolves to defaultControlPresenceTTL — 45 s, MQTT's
// 1.5× the 30 s beat — only when a hand-built set carries a zero. It is an ARGUMENT
// to Beat rather than something internal/presence reads, which is what keeps that
// package a leaf in both directions, and a FIELD on the collaborator set rather than a
// constant read here, which is the difference between a key an operator can turn and a
// key that is parsed, validated and printed in the startup line while nothing reads
// it. TestControlBeatUsesTheConfiguredPresenceTTL is the pin.
//
// WHAT IS STILL NOT A KNOB IS THE 30s BEAT, and the reason survives the TTL becoming
// configurable: a target's own period is what the beat body would have to carry to make
// THAT a knob, and a device dictating its own expiry is a device lengthening its own
// lease by lying — the writer rule from the other end. The TTL comes from the
// deployment's configuration, which is the operator's decision and not the Target's.
const controlRecentTargetsMax = 1000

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

// controlBeatRequest is the beat's body, and it carries the will and the optional
// LAN hints — and NOTHING ELSE.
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
	// THE BOUND IS Baked INTO decodeControlBody's ONE limit — maxControlBodyBytes — and
	// the caller does not repeat it: a second argument would be a second bound.
	if err := decodeControlBody(r.Body, &req); err != nil {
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

	// THE TTL IS READ OFF THE COLLABORATOR SET, and that one line is the difference
	// between LEVER_PRESENCE_TTL being a live key and being a parsed-and-rendered
	// decoration: s.deps.Control.PresenceTTL is cfg.PresenceTTL, and the resolver
	// falls back to 45 s only for a hand-built set that carries a zero.
	expiresAt, err := s.deps.Control.Presence.Beat(r.Context(), device.ID, device.UserID,
		device.Name, req.Will, req.LANAddrs, time.Now(), s.deps.Control.controlPresenceTTL())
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

	targets := make([]controlTargetResponse, 0, len(live))
	for _, lease := range live {
		targets = append(targets, controlTargetResponse{
			ID:        lease.DeviceID,
			Name:      lease.Name,
			ExpiresAt: lease.ExpiresAt,
			Will:      lease.Will,
			// THE SLICE IS COPIED BY THE REGISTRY ON THE WAY OUT (Live already
			// defensive-copies it), so handing it to the response is safe: a
			// caller that mutated its own copy cannot reach registry state.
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
