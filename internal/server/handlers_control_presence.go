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
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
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

// controlRecentTargetsDefault is how many live leases GET /v1/control/targets
// returns when the query names none, and controlRecentTargetsMax is the most one
// request may ask for.
//
// The default is a household's worth of Targets rather than a page's worth, and the
// ceiling exists so `?limit=1000000` cannot make lever build a response no client
// reads. Both are constants and not LEVER_ variables because no decision in this
// process reads either one.
//
// THE LEASE TTL IS NOT LIKE THEM, and the contrast is the reason this file no longer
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
const (
	controlRecentTargetsDefault = 100
	controlRecentTargetsMax     = 1000
)

// The presence routes' client-visible messages.
//
// Every one is a fixed literal here and NEVER a wrapped error's text, per
// respond.go's contract. There are four and each names a different fact, on the
// ground handlers_sync.go's message block states for its own four: two facts sharing
// one message is one message an operator cannot read.
const (
	// controlUnavailableMessage answers a nil control surface. ONE constant for
	// every route in this file and in handlers_control_commands.go, and the reason
	// it is shared rather than duplicated per route is that it is ONE deployment
	// fact — there is no control surface here — and it is the same fact wherever it
	// is reported.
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

// controlBeatRequest is the beat's body, and it carries the will and NOTHING ELSE.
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
// DisallowUnknownFields is what makes the three a 400 rather than a hint.
type controlBeatRequest struct {
	// Will is what this Target's disappearance means, and it must be one of the
	// three controlWill* members.
	Will string `json:"will"`
}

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
// It carries the four fields a Controller can act on and nothing that could hold a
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

	// THE TTL IS READ OFF THE COLLABORATOR SET, and that one line is the difference
	// between LEVER_PRESENCE_TTL being a live key and being a parsed-and-rendered
	// decoration: s.deps.Control.PresenceTTL is cfg.PresenceTTL, and the resolver
	// falls back to 45 s only for a hand-built set that carries a zero.
	expiresAt, err := s.deps.Control.Presence.Beat(r.Context(), device.ID, device.UserID,
		device.Name, req.Will, time.Now(), s.deps.Control.controlPresenceTTL())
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
		})
	}

	respondJSON(w, http.StatusOK, controlTargetsResponse{
		Targets:   targets,
		Limit:     limit,
		Truncated: truncated,
	})
}

// controlTargetsLimit reads the ?limit= query parameter, answering
// controlDefaultLimit when it is absent and an error when it is present but
// unusable.
//
// ABSENT IS THE DEFAULT AND NOT an error, on syncQueryParam's stated ground: an
// absent parameter is "whatever you think the default is", and a relist whose
// simplest form is a 400 would be a relist nobody scripts.
//
// A NEGATIVE value is refused rather than clamped, and the asymmetry with the over-
// cap case is the decision: over the ceiling is clamped DOWN to
// controlRecentTargetsMax, because asking for too much is harmless and refusing it
// would fail a working client; below zero is refused, because there is no reading of
// "give me -5 leases" that the caller would recognise as the one it meant.
//
// syncQueryParam is NOT reused. It answers (int64, error) with no ceiling and this
// route needs a default, a ceiling and a sign check; the copy is the same call the
// settings and sync pairs make of their own helpers, and what must not drift is the
// absent-is-the-default rule both follow.
func controlTargetsLimit(r *http.Request) (int, error) {
	value := strings.TrimSpace(r.URL.Query().Get("limit"))
	if value == "" {
		return controlDefaultLimit, nil
	}
	parsed, err := parseControlInt(value)
	if err != nil {
		return 0, err
	}
	if parsed <= 0 {
		return 0, fmt.Errorf("server: control targets limit %d is not positive", parsed)
	}
	if parsed > controlRecentTargetsMax {
		// Clamped DOWN, not refused: the client asked for more than lever will
		// answer and still gets a list. `truncated` is what tells it the list was
		// cut, so nothing is hidden by the clamp.
		return controlRecentTargetsMax, nil
	}
	return parsed, nil
}

// controlLimitFromQuery is the ?limit= parser both control routes share, and it is WHERE
// THE THREE RULES LIVE rather than in the two callers: absent is the default, a
// non-positive value is refused, and a value over a ceiling is clamped DOWN by the caller
// that owns the ceiling.
//
// It answers (limit, ok), and ok is FALSE for a value that is present and unusable: the
// caller answers controlBadLimitMessage without seeing a parse error, because naming the
// offending value in a body would be naming the caller's own query back at it for nothing.
//
// controlTargetsLimit and controlRecentCommandsLimit keep their own ceiling and are two
// lines each on top of this. What they must NOT do is drift on the rules above, and one
// parser body is what makes that a fact rather than an agreement between two readers.
func controlLimitFromQuery(r *http.Request) (int, bool) {
	value := strings.TrimSpace(r.URL.Query().Get("limit"))
	if value == "" {
		return controlDefaultLimit, true
	}
	parsed, err := parseControlInt(value)
	if err != nil || parsed <= 0 {
		return 0, false
	}
	return parsed, true
}

// respondControlDecodeError maps a body failure to its one status: 413 over the
// bound, 400 for every other way a body can be wrong.
//
// THE TWO ARE NOT COLLAPSIBLE and the tree has both precedents —
// respondNotificationDecodeError takes the 413 arm and handlePairingClaim folds it
// into a 400. This surface takes the 413 arm, on the notifications' stated ground
// that a body over the bound is a distinct client fact and folding it into a 400
// hides a version skew behind a syntax error.
func respondControlDecodeError(w http.ResponseWriter, err error) {
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		respondError(w, http.StatusRequestEntityTooLarge, controlTooLargeMessage)
		return
	}
	respondError(w, http.StatusBadRequest, controlMalformedBodyMessage)
}

// --- shared control-surface plumbing ------------------------------------------
//
// The names below are used by MORE THAN ONE control file, and they live here rather
// than in a third file because they are the control surface's decode-and-log
// plumbing and this file is the one a reader meets first. Each says in its own doc
// which routes reach it. The set has GROWN past the two files this section used to
// name — the stream's log arm now reaches errLogControlFailed, and the two ?limit=
// parsers share controlLimitFromQuery and controlDefaultLimit down here — and the
// reason they stay rather than moving is the one this paragraph gives: what must not
// drift is the BEHAVIOUR, and a helper that moved would be one more file for a leak
// sweep to miss.
//
// The DEFAULTS are the other half of that set and they do NOT live here, because each
// one is named for its route: controlRecentTargetsDefault in the const block above and
// controlRecentCommandsDefault in handlers_control_recent.go. They read the same value
// today and a reader of either route finds its number where the route is.

// maxControlBodyBytes bounds one request body on every control route.
//
// 512 is maxNotificationBodyBytes' number and it is the right class for a body
// whose whole payload is an id pair and one vocabulary word: the largest body on
// this surface is the command's, at roughly 150 bytes with generous indentation.
// The bound exists so a device cannot make lever read an arbitrary amount of memory
// per request, and it is deliberately small enough that a body carrying a PROMPT
// would not fit — which is the never-store rule enforced at the wire rather than
// only argued in a comment.
const maxControlBodyBytes = 512

// The remaining control-surface messages: the two routes' bodies share them, and
// each names a fact no other message in either file states.
const (
	// controlInternalMessage is the catch-all on both files. The underlying error
	// is logged through errLogControlFailed and never sent.
	controlInternalMessage = "the control request could not be completed"
	// controlMalformedBodyMessage answers every way a body can be wrong: absent,
	// unparseable, not an object, carrying trailing data, carrying an unknown key,
	// or carrying a field that is missing or empty. ONE message for all of them,
	// on notifyMalformedMessage's stated rule — telling a client which keys the
	// handler knows would document lever's schema in an error body.
	controlMalformedBodyMessage = "the request body must be a JSON object of known fields"
	// controlTooLargeMessage answers a body over maxControlBodyBytes. 413 and not
	// 400, on the notifications' stated ground: a body over the bound is a distinct
	// client fact and folding it into a 400 hides a version skew behind a syntax
	// error.
	controlTooLargeMessage = "the control request is too large"
	// controlBadLimitMessage answers a ?limit= that is present and unusable — not
	// an integer, or not positive. Its own message rather than the malformed-body
	// one, on syncTooManyRecordsMessage's ground: the query is not a body, and a
	// client that has to fix its request needs to know which part was wrong.
	//
	// BOTH ?limit= ROUTES ANSWER WITH IT. controlTargetsLimit and
	// controlRecentCommandsLimit have their own ceilings — 1000 and 500 — and one
	// refusal for a bad query, because the client's mistake is the same mistake
	// whatever route it made it on.
	controlBadLimitMessage = `the "limit" query parameter must be a positive integer`
)

// controlDefaultLimit is the ?limit= both control ?limit= routes answer with when the
// query names none.
//
// ONE VALUE AND NOT TWO, which is a deliberate collapse rather than a coincidence:
// controlRecentTargetsDefault and controlRecentCommandsDefault were both 100, and a
// default is not a policy anyone argues about the way a ceiling is. The two ceilings
// stay SEPARATE (controlRecentTargetsMax 1000, controlRecentCommandsMax 500) because
// they bound different things — leases in memory and rows on a ledger — and each
// says so where it is declared.
const controlDefaultLimit = 100

// decodeControlBody reads one bounded body into target, refusing everything the
// control surface's contract does not allow.
//
// THE SAME THREE RULES THE NOTIFICATIONS ROUTE'S DECODER MAKES, and they are the
// rules this surface needs rather than a second opinion:
//
//   - DisallowUnknownFields, so a key the handler does not declare is a 400. On a
//     surface whose bodies are an id pair and a vocabulary word, an unknown key is
//     either a version skew or a probe for a field this handler never reads — and a
//     `prompt` or `args` key is BOTH, which is the reason the bound above is 512.
//   - decoded.More() refuses a second JSON value rather than discarding it.
//   - http.MaxBytesReader's first argument is deliberately NIL, on
//     readSyncPushBody's stated ground: the writer argument ties the bound to the
//     connection by asking it to CLOSE it on overflow, and this surface answers 413
//     WITH A BODY — a closed connection would make that body undeliverable. The
//     bound is unchanged and the read still fails with *http.MaxBytesError at the
//     same byte.
//
// body is an io.ReadCloser and not an io.Reader because http.MaxBytesReader takes
// one; net/http owns r.Body and it is never closed here, on handlePairingClaim's
// rule.
func decodeControlBody(body io.ReadCloser, target any) error {
	decoded := json.NewDecoder(http.MaxBytesReader(nil, body, maxControlBodyBytes))
	decoded.DisallowUnknownFields()
	if err := decoded.Decode(target); err != nil {
		// io.EOF is what a Decode on an ABSENT body returns. It is not a syntax
		// error anyone can act on, but it is still the same 400: there is no
		// request to carry out.
		return fmt.Errorf("server: decode control body: %w", err)
	}
	if decoded.More() {
		return fmt.Errorf("server: decode control body: %w", errTrailingControlData)
	}
	return nil
}

// errTrailingControlData means a second JSON value followed the first.
//
// It is UNEXPORTED and no caller branches on it: respondControlDecodeError answers
// ONE 400 for every body failure and ONE 413 for the size one, so this exists so the
// wrap a reader sees says which of the failures it was. Nothing needs a sentinel in
// the AGENTS.md sense.
var errTrailingControlData = errors.New("the control body carries a second JSON value")

// errLogControlFailed is the one thing between a collaborator error and the log line
// on every failure arm of both control files — errLogNotifyFailed's and
// errLogSyncFailed's shape: a fixed subject plus the error's TYPE with %T, and none
// of its text.
//
// IT IS A FOURTH COPY RATHER THAN AN IMPORT, for the reason handlers_sync.go's gives
// about the first three: what must not drift is the BEHAVIOUR (log the TYPE, never
// the text), not the helper.
//
// THE LEAK IT ANSWERS IS THIS SURFACE'S OWN AND IT IS NOT A SECRET. A driver error
// from RecordCommand wraps the command id and a statement fragment; an error from
// the registry wraps nothing but a cancelled context. Neither is a credential —
// device tokens and pairing codes never reach these routes — and the type-only form
// is still the right one, because a command id is a client-issued key whose
// existence is worth logging in the aggregate and not worth printing.
//
// IT IS NOT ONLY FOR THE COMMANDS FILE. handleControlStream's recheck arm reaches
// it too, and that is the arm the ground was written for: RecheckTarget's error is
// cmd/lever's `fmt.Errorf("lever: read device ownership: %w", err)` over a pgx
// driver error, whose text can name a table, and the arm runs on a per-stream TIMER
// rather than per request.
func errLogControlFailed(err error) error {
	return fmt.Errorf("control: %T", err)
}

// parseControlInt reads a signed integer out of a query value.
//
// It exists so controlTargetsLimit reads as a policy — absent is the default,
// non-positive is refused, over the ceiling is clamped — rather than as an
// strconv call with three checks around it. The offending value is NOT named in the
// wrap's text: the caller answers a fixed 400 anyway, and the value is the caller's
// own query string.
func parseControlInt(value string) (int, error) {
	parsed, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("server: control integer %q is not a whole number", value)
	}
	return parsed, nil
}
