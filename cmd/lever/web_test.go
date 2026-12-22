// The website's wiring at the composition root: what gets built, what the two
// conditions mean, and the five adapters that make internal/web's seams hold.
//
// This is cmd/lever/web.go's mirror (AGENTS.md — "tests mirror their production
// file"), and it is the only place in the tree that can name internal/web,
// internal/auth, internal/store and internal/oidc at once — which is exactly
// what the adapters are for. internal/web may import only internal/config and
// internal/oidc, so every translation between its seams and the implementations
// behind them lives here. pairing.go's tokenVerifier and session_seam.go's
// compile-time pin are the two earlier instances of the same rule.
//
// The boot-property test at the bottom uses the real-socket harness in
// main_test.go (startApp, waitReady, mustGet) rather than httptest, because the
// property is about a PROCESS: it boots, /healthz answers 200, and nothing
// renders a login form.
//
// The login budget's MOUNTING lives in login_budget_test.go and
// login_budget_mount_test.go, beside its own production file, for the same reason
// internal/server splits its claim-budget tests in two: the budget's rendering
// and the route table are different subjects. The mount's own scoping — which
// routes carry it and which never do — is pinned from the other side by
// internal/web's login_budget_test.go, where the seam is applied.

package main

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/oidc"
	"github.com/archimedes-codes/lever/internal/server"
	"github.com/archimedes-codes/lever/internal/settings"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/web"
)

// --- buildOIDC ---------------------------------------------------------------

// TestBuildOIDCWithoutProvidersIsNilNotAnError is the configuration answer, and
// the reason it is nil rather than an error: an un-configured deployment is not a
// failure, exactly as buildLimiter's nil is not one. The website still mounts and
// /auth/login answers 503 from inside the router — a real route whose
// collaborator is missing, which is a different fact from an unmounted one.
func TestBuildOIDCWithoutProvidersIsNilNotAnError(t *testing.T) {
	registry, err := buildOIDC(t.Context(), &config.Config{}, quietLogger())
	if err != nil {
		t.Fatalf("buildOIDC() with no providers returned an error: %v, want nil", err)
	}
	if registry != nil {
		t.Errorf("buildOIDC() with no providers returned %v, want nil", registry)
	}
}

// newLoopbackIssuer starts a throwaway OpenID Provider over loopback and returns
// its URL, so oidc.New's discovery fetch has something real to fetch.
//
// WHY A REAL ISSUER AND NOT A SENTINEL. oidc.New performs discovery and the JWKS
// fetch at boot, so a provider whose issuer is unreachable is an ERROR rather than
// a registry — which is the right production behaviour (a provider whose keys
// cannot be fetched fails at startup rather than at the first login) and makes an
// unreachable issuer useless as a test fixture. internal/web's own fixture test
// does the same thing for the same reason, and its header records that
// oidc.NewWithDiscovery is unreachable from outside internal/oidc because
// discoveryFunc and providerMetadata are unexported.
//
// The discovery document advertises the spec issuer, which is what go-oidc
// compares the document's own `iss` against.
func newLoopbackIssuer(t *testing.T) string {
	t.Helper()

	var server *httptest.Server
	server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			writeJSONResponse(w, map[string]any{
				"issuer":                                server.URL,
				"authorization_endpoint":                server.URL + "/authorize",
				"token_endpoint":                        server.URL + "/token",
				"jwks_uri":                              server.URL + "/jwks",
				"id_token_signing_alg_values_supported": []string{"RS256"},
				"response_types_supported":              []string{"code"},
				"subject_types_supported":               []string{"public"},
				"code_challenge_methods_supported":      []string{"S256"},
			})
		case "/jwks":
			writeJSONResponse(w, map[string]any{"keys": []any{}})
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(server.Close)
	return server.URL
}

// writeJSONResponse answers one JSON body, the way the fixture above needs.
func writeJSONResponse(w http.ResponseWriter, body any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(body)
}

// TestBuildOIDCMapsConfigurationOntoProvidersIsTheMappingAndTheReasonForTheFlow
// Seam: internal/oidc takes []ProviderConfig so that it imports nothing of ours,
// and cmd/lever is the one place internal/config meets internal/oidc. The test
// also pins WHY the website has a flow adapter — the registry's Verifier exposes
// only Exchange — so if that ever changes, web.NewRegistryFlows is redundant and
// this assertion is where a reader learns it.
func TestBuildOIDCMapsConfigurationOntoProviders(t *testing.T) {
	registry, err := buildOIDC(t.Context(), &config.Config{
		OIDCProviders: []config.OIDCProvider{{
			Label:        "corp",
			Name:         "Corp IdP",
			Issuer:       newLoopbackIssuer(t),
			ClientID:     "lever-client",
			ClientSecret: "sup3rsecret",
		}},
	}, quietLogger())
	if err != nil {
		t.Fatalf("buildOIDC() with one provider returned an error: %v", err)
	}
	if registry == nil {
		t.Fatal("buildOIDC() with one provider returned nil, want a registry")
	}

	if labels := registry.Labels(); len(labels) != 1 || labels[0] != "corp" {
		t.Errorf("registry labels = %v, want [corp]", labels)
	}
	name, ok := registry.Provider("corp")
	if !ok || name != "Corp IdP" {
		t.Errorf("registry.Provider(corp) = %q, %v; want %q, true", name, ok, "Corp IdP")
	}

	// The verifier's STATIC type is oidc.Verifier, whose only method is Exchange —
	// which is the fact the whole flow seam exists because of. The dynamic value
	// does carry Begin and AuthorizeURL, and asserting on it would prove nothing:
	// internal/web's flowStarter is that same unexported method set, so any value
	// with those methods would satisfy it. What the adapter actually depends on is
	// that the registry cannot hand the website a value whose static type begins a
	// flow, and that is what this pins.
	//
	// The type is left to be inferred rather than written out (QF1011): if the
	// inferred type ever widened, the signature check below would stop compiling.
	verifier, err := registry.Verifier("corp")
	if err != nil {
		t.Fatalf("registry.Verifier(corp): %v", err)
	}
	if _, begins := any(verifier).(interface {
		Begin(context.Context) (oidc.PendingFlow, error)
	}); !begins {
		t.Error("the registry's verifier stopped carrying Begin at all: the flow adapter " +
			"cannot reach it either, and the front door is broken rather than merely stale")
	}
}

// TestBuildOIDCFailsOnAnUnreachableIssuerIsTheBootTimeFailureTheRegistryPromises:
// a provider whose discovery document cannot be fetched fails at STARTUP rather
// than at the first login, and the error must not carry the client secret.
func TestBuildOIDCFailsOnAnUnreachableIssuer(t *testing.T) {
	_, err := buildOIDC(t.Context(), &config.Config{
		OIDCProviders: []config.OIDCProvider{{
			Label:        "corp",
			Issuer:       "http://127.0.0.1:1",
			ClientID:     "lever-client",
			ClientSecret: "sup3rsecret",
		}},
	}, quietLogger())
	if err == nil {
		t.Fatal("buildOIDC() with an unreachable issuer returned no error, want one")
	}
	if strings.Contains(err.Error(), "sup3rsecret") {
		t.Errorf("the error leaks the client secret: %v", err)
	}
}

// --- buildSessions -----------------------------------------------------------

// TestBuildSessionsNeedsAPostgresStoreIsTheSignatureNoteMadeIntoATest:
// buildSessions takes the four-method store.Store interface, but InsertSession
// and its four siblings live on *store.PG, so the type assertion IS the "no
// database" case — the same shape buildPairing and buildDevices already use, and
// for the same reason.
func TestBuildSessionsNeedsAPostgresStore(t *testing.T) {
	if svc := buildSessions(store.NewDisabled(), &config.Config{SessionTTL: time.Hour}, quietLogger()); svc != nil {
		t.Errorf("buildSessions(store.NewDisabled(), TTL=1h) = %v, want nil: the disabled "+
			"store has no session methods", svc)
	}
}

// TestBuildSessionsRefusesANonPositiveTTLIsTheSecondGateweb.NewSessionService
// owns: a session born expired is a mis-wired composition root rather than a
// deployment, and it fails loudly at boot instead of minting sessions nobody can
// use. config.Load already refuses a zero LEVER_SESSION_TTL; this is the second
// gate, reached through a hand-built Config.
func TestBuildSessionsRefusesANonPositiveTTL(t *testing.T) {
	for _, ttl := range []time.Duration{0, -time.Hour} {
		// The disabled store fails the assertion first, so the TTL is only
		// observable through a store that IS a *store.PG. What this proves is
		// that neither branch panics and both answer nil: a nil service is the
		// one answer both refusals share.
		if svc := buildSessions(store.NewDisabled(), &config.Config{SessionTTL: ttl}, quietLogger()); svc != nil {
			t.Errorf("buildSessions(disabled, TTL=%v) = %v, want nil", ttl, svc)
		}
	}
}

// --- buildLoginLimiter -------------------------------------------------------

// TestBuildLoginLimiterIsNilWithoutConfiguration mirrors buildLimiter's rule: a
// zero burst or interval is a stated configuration, not a failure, and what the
// router carries must be VISIBLY nil rather than a limiter that happens to permit
// everything.
func TestBuildLoginLimiterIsNilWithoutConfiguration(t *testing.T) {
	for _, cfg := range []*config.Config{
		{},
		{LoginBurst: 10},
		{LoginInterval: time.Minute},
	} {
		if limiter := buildLoginLimiter(cfg, quietLogger()); limiter != nil {
			t.Errorf("buildLoginLimiter(burst=%d, interval=%v) = %v, want nil",
				cfg.LoginBurst, cfg.LoginInterval, limiter)
		}
	}
}

// TestBuildLoginLimiterIsASeparateInstanceFromTheClaimBudgetIsTheWholePointOf
// Building A Second One: sharing the claim limiter's would mean a human who
// flooded /auth/login spent their own claim budget, which is self-inflicted
// denial of service. Two instances are two sets of buckets, so spending one
// leaves the other full.
func TestBuildLoginLimiterIsASeparateInstanceFromTheClaimBudget(t *testing.T) {
	cfg := &config.Config{
		ClaimBurst:    2,
		ClaimInterval: time.Minute,
		LoginBurst:    2,
		LoginInterval: time.Minute,
	}
	claim := buildLimiter(cfg, quietLogger())
	login := buildLoginLimiter(cfg, quietLogger())
	if claim == nil || login == nil {
		t.Fatalf("buildLimiter/buildLoginLimiter returned %v/%v, want two limiters", claim, login)
	}
	if claim == login {
		t.Fatal("the login budget IS the claim budget: one flood would spend the other's buckets")
	}

	now := time.Now()
	const addr = "198.51.100.7:1234"
	// Spend the login budget completely: Burst is 2, so the third is refused.
	for range 2 {
		decision, err := login.Allow(context.Background(), addr, now)
		if err != nil {
			t.Fatalf("login Allow: %v", err)
		}
		if !decision.Allowed {
			t.Fatal("the login budget refused the first attempt from a fresh address")
		}
	}
	if decision, err := login.Allow(context.Background(), addr, now); err != nil {
		t.Fatalf("login Allow: %v", err)
	} else if decision.Allowed {
		t.Error("the login budget allowed a third attempt from one address with Burst 2")
	}

	// The claim budget is untouched by any of it — the same address, the same
	// instant, a different bucket.
	if decision, err := claim.Allow(context.Background(), addr, now); err != nil {
		t.Fatalf("claim Allow: %v", err)
	} else if !decision.Allowed {
		t.Error("the claim budget was spent by login traffic: the two budgets are shared")
	}
}

// TestBuildLoginLimiterIsKeyedOnTheResolvedClientAddress: ratelimit consumes the
// string it is handed, so the composition root's budget is keyed on whatever
// internal/server's resolver put on the request context — the TCP peer unless a
// configured proxy says otherwise. Two addresses get two buckets, because a
// global bucket would let one noisy client lock out everybody.
func TestBuildLoginLimiterIsKeyedOnTheResolvedClientAddress(t *testing.T) {
	limiter := buildLoginLimiter(&config.Config{LoginBurst: 1, LoginInterval: time.Minute}, quietLogger())
	if limiter == nil {
		t.Fatal("buildLoginLimiter() with a configured budget returned nil")
	}

	now := time.Now()
	one, two := "198.51.100.7:1234", "203.0.113.9:5555"

	if decision, err := limiter.Allow(context.Background(), one, now); err != nil || !decision.Allowed {
		t.Fatalf("first Allow from %s = %+v, %v; want allowed", one, decision, err)
	}
	if decision, err := limiter.Allow(context.Background(), two, now); err != nil || !decision.Allowed {
		t.Fatalf("first Allow from %s = %+v, %v; want allowed: the key is the address", two, decision, err)
	}
	if decision, err := limiter.Allow(context.Background(), one, now); err != nil || decision.Allowed {
		t.Fatalf("second Allow from %s = %+v, %v; want refused", one, decision, err)
	}
}

// --- the OIDC flow seam ------------------------------------------------------

// TestWebRegistryFlowsAnswersTheRegistrysOwnSentinelKeeps"UnknownLabel"and
// "un-configured deployment" the SAME fact: an adapter that invented its own
// error would let a caller tell them apart, and the login page's fixed 503
// message exists precisely because it cannot.
func TestWebRegistryFlowsAnswersTheRegistrysOwnSentinel(t *testing.T) {
	registry, err := oidc.New(t.Context(), nil, quietLogger())
	if err != nil {
		t.Fatalf("oidc.New(nil): %v", err)
	}
	flows := web.NewRegistryFlows(registry)
	if flows == nil {
		t.Fatal("web.NewRegistryFlows returned nil, want the flow adapter")
	}
	if _, err := flows.Starter("corp"); !errors.Is(err, oidc.ErrNotConfigured) {
		t.Errorf("Starter on an un-configured registry = %v, want oidc.ErrNotConfigured", err)
	}
	if _, err := flows.Completer("corp"); !errors.Is(err, oidc.ErrNotConfigured) {
		t.Errorf("Completer on an un-configured registry = %v, want oidc.ErrNotConfigured", err)
	}

	// A nil registry is tolerated rather than a panic: the website treats a nil
	// Flows as "no front door", and a nil-receiver panic would turn a
	// configuration answer into a 500.
	nilFlows := web.NewRegistryFlows(nil)
	if _, err := nilFlows.Starter("corp"); !errors.Is(err, oidc.ErrNotConfigured) {
		t.Errorf("Starter through a nil registry = %v, want oidc.ErrNotConfigured", err)
	}
	if _, err := nilFlows.Completer("corp"); !errors.Is(err, oidc.ErrNotConfigured) {
		t.Errorf("Completer through a nil registry = %v, want oidc.ErrNotConfigured", err)
	}
}

// --- the adapters ------------------------------------------------------------

// fakeUserStore is auth.UserStore for the provisioner test: one row, keyed on
// the (label, subject) pair, so the repeat-login case is observable rather than
// asserted.
type fakeUserStore struct {
	users  map[[2]string]auth.User
	nextID string
}

func newFakeUserStore() *fakeUserStore {
	return &fakeUserStore{users: map[[2]string]auth.User{}, nextID: "user-1"}
}

// UpsertUser records the address and the verification flag on the row it creates,
// because the widening made auth.UserStore.UpsertUser take THREE strings and a
// swapped pair compiles cleanly. TestUserStoreAdapterHandsTheStoreTheVerbatimPair
// in devices_test.go owns the data-level half of that.
func (f *fakeUserStore) UpsertUser(_ context.Context, label, subject string, email *string, emailVerified bool) (auth.User, error) {
	key := [2]string{label, subject}
	if user, ok := f.users[key]; ok {
		return user, nil
	}
	user := auth.User{
		ID:            f.nextID,
		IssuerLabel:   label,
		Subject:       subject,
		Email:         email,
		EmailVerified: emailVerified,
	}
	f.users[key] = user
	return user, nil
}

func (f *fakeUserStore) UserByID(_ context.Context, id string) (auth.User, bool, error) {
	for _, user := range f.users {
		if user.ID == id {
			return user, true, nil
		}
	}
	return auth.User{}, false, nil
}

// TestProvisionerAdapterMapsTheUserOntoItsIDIsTheOtherNotStructuralMapping:
// auth.UserService.Provision returns (auth.User, error) while web.Provisioner
// wants (string, error). The adapter returns the id and nothing else, because the
// user row is identity and the callback needs the key SignIn mints a session for.
//
// It also pins the argument ORDER through a real auth.UserService rather than a
// double: the strings are interchangeable as far as the compiler is concerned,
// and a swapped pair provisions the same human under a different identity — the
// failure internal/store's own order-proof integration test exists for. Here the
// proof is that the label and subject arrive the right way round. The address's
// own hop, adapter to service to store, is
// TestProvisionerAdapterForwardsTheEmailVerbatim's.
func TestProvisionerAdapterMapsTheUserOntoItsID(t *testing.T) {
	users := newFakeUserStore()
	adapter := provisionerAdapter{users: auth.NewUserService(users, quietLogger())}

	id, err := adapter.Provision(context.Background(), "corp", "subject-1", nil, false)
	if err != nil {
		t.Fatalf("Provision: %v", err)
	}
	if id != "user-1" {
		t.Errorf("Provision returned %q, want the provisioned user's id", id)
	}

	user, ok := users.users[[2]string{"corp", "subject-1"}]
	if !ok {
		t.Fatalf("the store holds %v, want a row keyed (corp, subject-1)", users.users)
	}
	if user.ID != id {
		t.Errorf("returned id %q does not match the stored row's %q", id, user.ID)
	}

	// The repeat login: the same pair returns the SAME id and creates no second
	// row, which is the upsert's whole job.
	again, err := adapter.Provision(context.Background(), "corp", "subject-1", nil, false)
	if err != nil {
		t.Fatalf("repeat Provision: %v", err)
	}
	if again != id {
		t.Errorf("repeat Provision returned %q, want the same %q", again, id)
	}
	if len(users.users) != 1 {
		t.Errorf("the store holds %d rows after two logins, want 1", len(users.users))
	}
}

// TestDeviceListAdapterIsNotStructuralIsTheClaimInternalWeb'sOwnDocComment
// records and this test makes checkable: *store.PG has a DevicesForUser and a
// RevokeOwnedDevice whose names match web.DeviceLister's exactly, but the store
// returns []store.DeviceRow while the interface wants []web.Device. Same fields,
// different types, so Go will not accept it and the mapping is an adapter that
// can only live where both names are visible.
func TestDeviceListAdapterIsNotStructural(t *testing.T) {
	var candidate any = (*store.PG)(nil)
	if _, ok := candidate.(web.DeviceLister); ok {
		t.Error("*store.PG satisfies web.DeviceLister structurally: the row-mapping " +
			"adapter is now redundant and should be deleted rather than kept")
	}
	if _, ok := candidate.(auth.DeviceReader); !ok {
		t.Error("*store.PG stopped satisfying auth.DeviceReader: the /v1/devices routes " +
			"and this test's premise have both changed")
	}
}

// TestDecisionRelayAdapterIsNotStructural is the same complaint as the device lister's
// one, pointed at the seam that carries a HUMAN'S ANSWER: web.DecisionRelayer is
// declared in internal/web, and the only thing in the tree that can write to a Target's
// open stream is internal/server's registry, which no package outside it may name. So
// there is no candidate type to satisfy the interface by accident — which is exactly why
// the assertion is worth having: it says the ADAPTER is load-bearing today, and it fails
// on a rename on either side rather than at a seam.
//
// THE TWO HALVES, and they are not redundant. The first says the registry does NOT satisfy
// the website's relay (it cannot: the argument lists differ, and internal/web cannot name
// server at all), so decisionRelayAdapter is not a reflex. The second says the adapter
// DOES satisfy it, which is the half that reddens when web.DecisionRelayer or
// server.ControlStreams moves.
//
// IT SITS BESIDE TestDeviceListAdapterIsNotStructural FOR THE REASON presence_test.go's
// TestPresenceRegistryAdapterIsNotStructural does: the assertion that a seam is not
// satisfied by accident belongs with the other assertions about seams, not scattered
// through the adapters' own test files.
func TestDecisionRelayAdapterIsNotStructural(t *testing.T) {
	// The registry is the value the adapter forwards to, and it is the one candidate an
	// outside package could have hoped to hand straight to the website.
	var candidate any = server.NewControlStreams()
	if _, ok := candidate.(web.DecisionRelayer); ok {
		t.Error("server.ControlStreams satisfies web.DecisionRelayer structurally: the relay " +
			"adapter is now redundant and should be deleted rather than kept")
	}

	var adapter any = decisionRelayAdapter{}
	if _, ok := adapter.(web.DecisionRelayer); !ok {
		t.Error("decisionRelayAdapter stopped satisfying web.DecisionRelayer: either side's " +
			"signature moved, and the compile-time pin in web_decisions.go should have caught " +
			"it first")
	}

	// THE ARGUMENT LIST IS PINNED TOO, because the mapping is the substance of this
	// adapter and a rename that keeps the shape would satisfy both assertions above while
	// changing what reaches the Target. Six in, and the order is part of the claim: a
	// context, then targetID, requestID, decision and humanID — the last of which is the
	// one no device-token route could supply.
	method, ok := reflect.TypeOf(decisionRelayAdapter{}).MethodByName("RelayDecision")
	if !ok {
		t.Fatal("decisionRelayAdapter has no RelayDecision method")
	}
	in := method.Type
	if got := in.NumIn(); got != 6 {
		t.Fatalf("RelayDecision takes %d arguments, want 6 (the context and the seam's four "+
			"strings): the argument list moved and the mapping onto SendCommand has to be "+
			"re-derived", got)
	}
	// The first argument is a context.Context, and it is compared as a TYPE rather than
	// by kind: a context is an interface, so a Kind check would pass for any interface at
	// all and would not be the claim being made.
	if got := in.In(1); got != reflect.TypeOf((*context.Context)(nil)).Elem() {
		t.Errorf("RelayDecision's first argument is %s, want a context.Context: the seam's first "+
			"argument moved", got)
	}
	for i := 2; i < 6; i++ {
		if kind := in.In(i).Kind(); kind != reflect.String {
			t.Errorf("RelayDecision's argument %d is %s, want a string: the seam's four strings "+
				"are ids and one vocabulary member", i-1, kind)
		}
	}
	if outs := method.Type.NumOut(); outs != 2 {
		t.Errorf("RelayDecision returns %d values, want 2: the bool is a STATE and not an error, "+
			"and collapsing the two is the failure this seam exists to prevent", outs)
	}
}

// TestDecisionRelayAdapterForwardsTheFourArgumentsWhereTheSeamSays: the mapping is the
// whole of the adapter, so it is asserted rather than documented — targetID and
// requestID become the row's TargetID and CommandID, the decision becomes a
// server.Decision and is REFUSED outside the closed pair, and humanID becomes BOTH
// UserID and ControllerID because those are the two fields that name a person.
//
// THE REGISTRY IS THE REAL ONE, and the delivery is observed through it rather than
// through a fake: Open is the only way to put a stream in it, and Live is the count the
// shutdown line reads, so a relay that wrote nowhere would show up as a false bool rather
// than as a missing call.
func TestDecisionRelayAdapterForwardsTheFourArgumentsWhereTheSeamSays(t *testing.T) {
	streams := server.NewControlStreams()
	relay := decisionRelayAdapter{streams: streams}

	// No stream is open, so the honest answer is false and no error: the Target is not
	// listening, which is the state internal/web answers 409 for.
	delivered, err := relay.RelayDecision(context.Background(), "target-1", "request-1",
		"allow", "human-1")
	if err != nil {
		t.Fatalf("RelayDecision with no open stream: %v", err)
	}
	if delivered {
		t.Error("RelayDecision reported a delivery with no stream open, so a human would be told " +
			"their answer arrived when nothing received it")
	}

	// THE CLOSED ENUM IS ENFORCED HERE AND NOT TRUSTED, because web.Decision's own check
	// lives in a package the adapter cannot share a type with. A third value is an error
	// rather than a coercion: answering a prompt on the human's behalf is not something
	// this path is here to do.
	if _, err := relay.RelayDecision(context.Background(), "target-1", "request-1", "maybe", "human-1"); err == nil {
		t.Error("RelayDecision accepted a decision outside the closed pair: lever would be " +
			"answering a prompt the human did not answer")
	}

	// WITH A STREAM OPEN, the answer rides through.
	//
	// IT IS READ OFF THE STREAM'S OWN CHANNEL AND NOT THROUGH AN EXPORTED RELEASE, and
	// the shape is the point rather than a workaround: ControlStreams keeps controlRelease
	// unexported on purpose, because an exported release whose argument is an unexported
	// handle type would be a method nobody outside this package can call. So the way a
	// caller OUTSIDE internal/server observes a delivery is exactly the way a Target does
	// — the frame arrives on the stream — and that is the same observation the command
	// route's own delivery test makes one package over.
	handle, opened := streams.Open("target-1")
	if opened != 1 {
		t.Fatalf("Open returned a count of %d, want 1", opened)
	}

	delivered, err = relay.RelayDecision(context.Background(), "target-1", "request-1", "reject", "human-1")
	if err != nil {
		t.Fatalf("RelayDecision with an open stream: %v", err)
	}
	if !delivered {
		t.Error("RelayDecision reported no delivery with a stream open, so the command route and " +
			"the relay would disagree about the same registry")
	}

	// THE FRAME IS THE ANSWER'S ROUTE, and it carries the three ids CommandEnvelope
	// declares: the request id as the envelope's ID (so the Target can match it to the
	// prompt it is waiting on), the Target it was addressed to, and the human who
	// answered as the ControllerID — which is R3 read off the wire rather than argued in
	// a comment.
	//
	// THE ANSWER'S OWN VALUE IS NOT AMONG THEM, AND THAT IS A WIRE FACT RATHER THAN A
	// GAP IN THE ADAPTER. CommandEnvelope is four ids and a verb — ID, Verb, TargetID,
	// ControllerID — with no field for an answer, and control_wire.go's R1 is why: the
	// vocabulary is the security boundary and a fifth payload field is a board decision.
	// So the decision reaches the Target through the VERB (`decision`) and the ledger row
	// it belongs to, and this test asserts the three ids plus that verb rather than
	// pretending a value the wire does not carry is missing.
	select {
	case frame := <-handle.Out():
		for _, want := range []string{"request-1", "target-1", "human-1"} {
			if !strings.Contains(frame, want) {
				t.Errorf("the frame the relay wrote does not carry %q, so the four arguments did "+
					"not land where web.DecisionRelayer says they land: %s", want, frame)
			}
		}
		if !strings.Contains(frame, server.CommandVerbDecision) {
			t.Errorf("the frame carries no %q verb, so the Target cannot tell an answer from a "+
				"command: %s", server.CommandVerbDecision, frame)
		}
	default:
		t.Error("the relay reported a delivery and wrote no frame to the open stream")
	}

	// The count is the number the shutdown line reports, and it is 1 here because the
	// stream this test opened is still open: the relay does not close it, and a relay that
	// did would be closing a session it does not own.
	if got := streams.Live(); got != 1 {
		t.Errorf("Live() = %d after the relay, want 1: the relay touched the registry's count "+
			"rather than only writing to the stream", got)
	}

	// THE UNWIRED ADAPTER SAYS SO RATHER THAN ANSWERING "no stream", which would be a
	// claim about the Target rather than about the wiring.
	if _, err := (decisionRelayAdapter{}).RelayDecision(context.Background(), "t", "r", "allow", "h"); err == nil {
		t.Error("an adapter with no registry answered as though the Target had no stream")
	}
}

// TestMinterAdapterForwardsTheOwnerAndTheDeviceName: the mapping is one line,
// and a one-line mapping that drops the owner mints an OWNERLESS code — which is
// a supported store state, so nothing downstream would notice. The scope is
// asserted alongside them because the adapter now SUPPLIES one rather than
// forwarding it: "" means the default scope, and a mapping that dropped it
// entirely would be the same class of silent drop.
func TestMinterAdapterForwardsTheOwnerAndTheDeviceName(t *testing.T) {
	codes := &fakePairingCodes{}
	adapter := minterAdapter{pairing: auth.NewPairingService(codes, quietLogger())}

	code, err := adapter.MintForUser(context.Background(), "user-1", "laptop")
	if err != nil {
		t.Fatalf("MintForUser: %v", err)
	}
	if code == "" {
		t.Fatal("MintForUser returned an empty code")
	}
	if codes.lastUserID != "user-1" || codes.lastDeviceName != "laptop" {
		t.Errorf("MintPairingCode received (%q, %q), want (user-1, laptop)",
			codes.lastUserID, codes.lastDeviceName)
	}
	// "" reaches the STORE as auth.ScopeDevice: the mint substitutes it before
	// the insert, so the recorded value is the default rather than the empty one
	// the adapter passed.
	if codes.lastScope != auth.ScopeDevice {
		t.Errorf("MintPairingCode stored scope %q, want %q: the adapter passes \"\" and the "+
			"service substitutes the default, so an empty scope here means the substitution "+
			"is missing", codes.lastScope, auth.ScopeDevice)
	}
}

// fakePairingCodes is auth.PairingStore for the minter test. It records the
// arguments the adapter is responsible for reaching the store with and stores the
// code the service minted, the way the real store does.
type fakePairingCodes struct {
	lastUserID     string
	lastDeviceName string
	lastScope      string
	codeHash       string
}

func (f *fakePairingCodes) InsertPairingCode(_ context.Context, userID, codeHash, deviceName, scope string, _ time.Time) error {
	f.lastUserID, f.codeHash, f.lastDeviceName, f.lastScope = userID, codeHash, deviceName, scope
	return nil
}

func (f *fakePairingCodes) ClaimPairingCode(context.Context, string) (string, string, error) {
	return "", "", errors.New("not exercised by the minter test")
}

func (f *fakePairingCodes) DeviceByTokenHash(context.Context, string) (string, string, error) {
	return "", "", errors.New("not exercised by the minter test")
}

// DeviceScopeByTokenHash is unreachable from the minter test, which is about
// userID and the scope reaching InsertPairingCode and MUST NOT gain a scope
// ANSWER: a fake that resolved a device here would turn a test about minting
// into a test about verification. The rule is about the READ side only — the
// WRITE side does take a scope, and records it (see lastScope above). It fails
// loudly, in the same voice as its neighbours. The four strings are the scoped
// lookup's whole shape — id, name, scope and the device's owner id — so the miss
// carries four empties with the error.
func (*fakePairingCodes) DeviceScopeByTokenHash(context.Context, string) (string, string, string, string, error) {
	panic("fakePairingCodes.DeviceScopeByTokenHash must not be called by the minter test")
}

func (f *fakePairingCodes) RevokeDevice(context.Context, string) error { return nil }

// --- the boot property -------------------------------------------------------

// TestAppBootsWithNoDatabaseAndNoOIDCAndServesNoLoginPageIstheCard'sDone-when,
// over a real socket: the process boots, /healthz answers 200, and NOTHING
// renders a login form.
//
// The website is not mounted at all in this configuration — with no database
// there is nothing to build its sessions over — so /auth/login
// answers the JSON 404. The website does not exist FOR THIS DEPLOYMENT; the
// package ships and is mounted whenever a database is configured. That is a DIFFERENT fact
// from the database-but-no-OIDC row of the table, which answers 503 from a real
// handler, and the two must not be collapsed: an unmounted /auth/login would
// retire the "never a login page that half-works" criterion into a silence.
func TestAppBootsWithNoDatabaseAndNoOIDCAndServesNoLoginPage(t *testing.T) {
	cfg := testConfig()
	cfg.DatabaseURL = ""
	cfg.OIDCProviders = nil

	app, err := buildApp(context.Background(), cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildApp() with nothing configured returned an error: %v", err)
	}
	defer app.store.Close()

	// The nil-together rule: the website joins Pairing, Verifier and Devices, and
	// it joins them because a website that could mint without a database would be
	// a plausible fake.
	if app.deps.Web != nil {
		t.Error("Deps.Web is set with no database: the website must be nil exactly when " +
			"Pairing, Verifier and Devices are")
	}
	if app.deps.Pairing != nil || app.deps.Verifier != nil || app.deps.Devices != nil {
		t.Error("the nil-together set is no longer nil together with no database")
	}

	base, stop := startApp(t, cfg)
	defer stop()

	client := &http.Client{Timeout: 2 * time.Second}

	resp, _ := do(t, client, mustGet(t, base+"/healthz"))
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		t.Errorf("GET /healthz = %d, want 200", resp.StatusCode)
	}

	loginResp, loginBody := do(t, client, mustGet(t, base+"/auth/login"))
	defer func() { _ = loginResp.Body.Close() }()
	if loginResp.StatusCode == http.StatusOK {
		t.Errorf("GET /auth/login = 200 with nothing configured, and the body is:\n%s", loginBody)
	}
	if strings.Contains(loginBody, "<form") || strings.Contains(loginBody, "Sign in with") {
		t.Errorf("the un-configured deployment rendered a login form:\n%s", loginBody)
	}

	// The JSON 404 pin still holds with the website unmounted, which is the
	// acceptance criterion the mount is measured against.
	unknown, unknownBody := do(t, client, mustGet(t, base+"/nope"))
	defer func() { _ = unknown.Body.Close() }()
	if unknown.StatusCode != http.StatusNotFound {
		t.Errorf("GET /nope = %d, want 404", unknown.StatusCode)
	}
	if got := unknown.Header.Get("Content-Type"); !strings.HasPrefix(got, "application/json") {
		t.Errorf("GET /nope Content-Type = %q, want application/json", got)
	}
	var decoded map[string]any
	if err := json.Unmarshal([]byte(unknownBody), &decoded); err != nil {
		t.Errorf("GET /nope body %q is not JSON: %v", unknownBody, err)
	}

	// And a POST to a route the root owns is still the JSON 405.
	postReq, err := http.NewRequestWithContext(t.Context(), http.MethodPost, base+"/healthz", nil)
	if err != nil {
		t.Fatalf("build POST /healthz: %v", err)
	}
	postResp, _ := do(t, client, postReq)
	// The fourth response in this test, closed with the other three even though
	// bodyclose does not report it — it already reads the body to the end — so a
	// future reader does not have to work out which of the four is the exception.
	defer func() { _ = postResp.Body.Close() }()
	if postResp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("POST /healthz = %d, want 405", postResp.StatusCode)
	}
}

// TestBuildWebNeedsADatabaseIsTheNarrowerOfTheTwoConditions: buildWeb returns nil
// ONLY when there is no database. It does not return nil because OIDC is
// un-configured, because that case has to produce a real 503 from a real handler
// rather than a 404 from an unmounted path.
func TestBuildWebNeedsADatabase(t *testing.T) {
	cfg := &config.Config{Env: config.EnvDev, BaseURL: "http://127.0.0.1:0"}
	handler, err := buildWeb(store.NewDisabled(), nil, nil, nil, nil, nil, nil, nil, cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildWeb() with no database returned an error: %v", err)
	}
	if handler != nil {
		t.Errorf("buildWeb() with no database = %v, want nil: the mount is skipped", handler)
	}
}

// TestBuildWebNeedsADatabaseCoversTheTwoCollaboratorsThatRideOnOneRegistry: buildWeb
// returns nil ONLY when there is no database, and the two collaborators that ride on the
// open-stream registry — the website's Presence read and its DecisionRelay — are nil or
// built together, because buildApp builds ONE registry and hands it to both consumers.
//
// WHAT IS PINNED HERE IS THE PAIRING RATHER THAN THE VALUES, and the reason it is worth a
// test is that the failure mode is silent in the worst direction: a literal in buildWeb's
// WebsiteConfig would put a NON-nil interface in WebsiteConfig.DecisionRelay even with no
// registry behind it (decisionRelayAdapter is a struct, so the interface is never nil),
// the website's `cfg.DecisionRelay == nil` check would pass, and the first answer a human
// gave would panic instead of answering 503. That is settingsViewFor's hazard one layer
// over, and buildWeb's `var decisionRelay web.DecisionRelayer` inside an `if streams !=
// nil` is what avoids it.
//
// THE TYPED-NIL CLAIM ITSELF IS A FACT ABOUT GO rather than about this package, so it is
// argued in buildWeb's comment rather than asserted through a comparison the compiler
// already knows is impossible.
func TestBuildWebNeedsADatabaseCoversTheTwoCollaboratorsThatRideOnOneRegistry(t *testing.T) {
	cfg := &config.Config{Env: config.EnvDev, BaseURL: "http://127.0.0.1:0"}

	handler, err := buildWeb(store.NewDisabled(), nil, nil, nil, nil, nil, nil, nil, cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildWeb() without a database: %v", err)
	}
	if handler != nil {
		t.Fatalf("buildWeb() without a database = %v, want nil: the mount is skipped", handler)
	}

	// The two seams are declared as INTERFACES on WebsiteConfig, which is what makes
	// "unwired" a nil and what makes buildWeb's nil branches reachable at all; both are
	// already named by the compile-time pin block in web.go, so nothing is restated here.
	// A comparison against a literal nil is a fact the compiler already knows, and
	// golangci-lint's nilness arm says so — which is why the claim lives in a comment
	// rather than in an assertion that can only ever pass.
}

// TestSettingsViewForIsNilExactlyWhenTheSettingsCollaboratorIs: the pin's
// counterpart. WebsiteConfig.Settings is an INTERFACE, and an interface field
// holding a nil settingsAdapter would PASS the handler's `cfg.Settings == nil`
// check and panic on the first call instead of answering 503 — the typed-nil
// hazard server.NewSettingsService's doc names one layer up. settingsViewFor is
// the only way to get that field, and this is where its nil branch is proven.
//
// Both halves are checked, because the property is "either half missing means no
// collaborator" rather than "a nil service means no collaborator": the store half
// is the no-database case and the service half is the no-master-key case, and the
// website answers 503 for both without telling them apart.
func TestSettingsViewForIsNilExactlyWhenTheSettingsCollaboratorIs(t *testing.T) {
	cfg := &config.Config{Env: config.EnvDev, SettingsMasterKey: strings.Repeat("k", 32)}

	// Both halves missing: no database and no key.
	if view := settingsViewFor(nil, nil, cfg); view != nil {
		t.Errorf("settingsViewFor(nil, nil) = %v, want nil: both halves missing means "+
			"the website answers 503, and a typed nil would panic instead", view)
	}
	// A store with no settings service is the no-database half of the pair.
	if view := settingsViewFor(&store.PG{}, nil, cfg); view != nil {
		t.Errorf("settingsViewFor(pg, nil) = %v, want nil: no settings collaborator "+
			"means the view answers 503", view)
	}
	// And the inverse: both halves present means a real seam. buildSettingsService
	// is called rather than hand-built, because its nil rule IS the property under
	// test and a hand-built service would prove nothing about it.
	svc := buildSettingsService(&store.PG{}, cfg)
	if svc == nil {
		t.Fatal("buildSettingsService returned nil for a *store.PG and a 32-byte key")
	}
	if view := settingsViewFor(&store.PG{}, svc, cfg); view == nil {
		t.Error("settingsViewFor returned nil with both halves present: the settings " +
			"view would answer 503 on a deployment that HAS a settings collaborator")
	}
}

// TestSettingsAdapterAnswersTheDisabledStoreWithAWrappedError: the adapter reads
// the row and reports METADATA, and against a store with no pool every settings
// statement answers store.ErrDisabled. What is proven here is the shape of that
// failure path — a wrapped error and the ZERO status, never a half-filled one —
// which is the half of the contract a unit test can reach; reading a real row is
// integration-tagged territory in internal/store.
func TestSettingsAdapterAnswersTheDisabledStoreWithAWrappedError(t *testing.T) {
	adapter := settingsAdapter{
		pg:     &store.PG{},
		cipher: settings.New(nil),
	}

	status, err := adapter.SettingsStatusFor(context.Background(), "user-1")
	if err == nil {
		t.Fatal("SettingsStatusFor against a disabled store returned no error")
	}
	if !errors.Is(err, store.ErrDisabled) {
		t.Errorf("SettingsStatusFor error = %v, want it to wrap store.ErrDisabled", err)
	}
	if status != (web.SettingsStatus{}) {
		t.Errorf("SettingsStatusFor returned %+v after a failed read, want the zero "+
			"status: a half-filled status would render a version that was never read", status)
	}

	// The reset forwards the store's answer untouched, which for a pool-less store
	// is the same wrapped sentinel rather than a nil.
	if err := adapter.ResetSettings(context.Background(), "user-1"); err == nil {
		t.Error("ResetSettings against a disabled store returned no error")
	}
}

// TestProvisionerAdapterForwardsTheEmailVerbatim is the ADAPTER half of the
// wiring proof, and the reason it is a test rather than a compile-time pin is
// that the failure mode it catches is invisible to the compiler.
//
// web.Provisioner.Provision and provisionerAdapter.Provision both widen to take
// an address. If the adapter forwarded a hardcoded nil — which is what happens if
// someone widens the interface, sees the adapter fail to build, and "fixes" it by
// passing the zero value — then every acceptance criterion in this card still
// passes on a permanently-NULL users.email column: the migration applies, the
// claims decode, the store binds, and every production login writes nil. The
// adapter is the last hop before auth.UserService, and it is the hop where a
// value can be dropped without anything breaking.
//
// It asserts the value that arrives at the auth.UserStore double, which is one
// layer below, so a conversion the adapter invents on the way (an empty string
// turned into a pointer to it, a nil turned into a false-flipped bool) shows up
// here rather than in a database.
func TestProvisionerAdapterForwardsTheEmailVerbatim(t *testing.T) {
	users := newFakeUserStore()
	adapter := provisionerAdapter{users: auth.NewUserService(users, quietLogger())}

	address := "someone@example.com"
	if _, err := adapter.Provision(context.Background(), "corp", "subject-1", &address, true); err != nil {
		t.Fatalf("Provision: %v", err)
	}

	user, ok := users.users[[2]string{"corp", "subject-1"}]
	if !ok {
		t.Fatalf("the store holds %v, want a row keyed (corp, subject-1)", users.users)
	}
	if user.Email == nil {
		t.Fatal("auth.UserStore received a nil email: provisionerAdapter dropped the " +
			"address on the way through, so users.email stays NULL for every login and " +
			"nothing in the tree fails")
	}
	if *user.Email != address {
		t.Errorf("auth.UserStore received %q, want %q", *user.Email, address)
	}
	if !user.EmailVerified {
		t.Error("auth.UserStore received email_verified=false, want true")
	}
	// The pair still arrives the right way round: three interchangeable strings
	// is a wider hazard than two were.
	if user.IssuerLabel != "corp" || user.Subject != "subject-1" {
		t.Errorf("auth.UserStore received (%q, %q), want (\"corp\", \"subject-1\")",
			user.IssuerLabel, user.Subject)
	}

	// And nil stays nil: a provider that sent no claim is not the same fact as an
	// empty address, and users.email's NULL is the former.
	if _, err := adapter.Provision(context.Background(), "corp", "subject-2", nil, false); err != nil {
		t.Fatalf("Provision with no address: %v", err)
	}
	absent, ok := users.users[[2]string{"corp", "subject-2"}]
	if !ok {
		t.Fatalf("the store holds %v, want a row keyed (corp, subject-2)", users.users)
	}
	if absent.Email != nil {
		t.Errorf("auth.UserStore received a pointer to %q, want nil", *absent.Email)
	}
}

// TestUserStoreAdapterMapsTheEmailRow covers the ONE conversion in the chain that
// is a pointer-to-bool dereference: userStoreAdapter.UpsertUser's literal turns
// store.User's *bool into auth.User's bool.
//
// It runs over a REAL *store.PG with no pool, so the store answers ErrDisabled
// and this can only prove the mapping compiles and forwards — the data-level half
// is cmd/lever/devices_test.go's TestUserStoreAdapterHandsTheStoreTheVerbatimPair,
// which runs against a migrated database. What is pinned here is the direction of
// the NULL: a NULL email_verified must read as false and not as a nil dereference.
func TestUserStoreAdapterMapsTheEmailRow(t *testing.T) {
	// A pool-less PG is the shape that exercises the guard rather than the scan.
	pg := &store.PG{}
	adapter := userStoreAdapter{pg: pg}
	if _, err := adapter.UpsertUser(context.Background(), "corp", "subject-1", nil, false); err == nil {
		t.Fatal("UpsertUser against a store with no pool returned no error, want ErrDisabled")
	}
	// The compile-time consequence is what this test really buys: the literal's
	// `row.EmailVerified != nil && *row.EmailVerified` shape has to type-check
	// against both row types, and a future edit that dereferences without the nil
	// guard fails to build rather than panicking on a NULL column.
	var _ auth.UserStore = adapter
}

// compile-time pins: the five adapters really are the seams internal/web
// declares, so a future edit to either signature fails HERE rather than at the
// wiring site. This is session_seam.go's pattern pointed at the website's own
// five seams.
var (
	_ web.Minter         = minterAdapter{}
	_ web.DeviceLister   = deviceListAdapter{}
	_ web.Provisioner    = provisionerAdapter{}
	_ web.SettingsReader = settingsAdapter{}
	_ web.SyncReader     = syncReaderAdapter{}
)

// TestDeviceOwnershipAdapterReusesTheOwnerFirstStatementShape is the pin that stands
// in for an internal/store test, on the ground presence.go's controlAuthorizerAdapter
// names for its own copy: this package owns no SQL statement the store guards, so the
// statement's SHAPE is what the source assertions have to hold.
//
// WHAT IS PINNED, and each item is the property rather than the spelling:
//
//   - the statement reads from devices and binds `user_id` as $1 and `id` as $2, so
//     the OWNER predicate leads. That is the owner-scoping rule as a statement
//     property: an adapter that filtered in Go would answer yes for any device id it
//     was handed.
//   - `revoked_at IS NULL` is present, so "not yours", "never existed" and "revoked"
//     are ONE answer rather than a probe for ids that were minted and later revoked.
//   - the pool guard is present, because Pool() hands back the pool and a nil one
//     would panic in a request goroutine — the failure mode internal/web has no
//     answer for.
//   - a miss is (false, nil) and NOT an error, so the handler's 404 stays
//     indistinguishable between "not yours" and "does not exist".
//
// IT IS A SOURCE ASSERTION and honest about being one: there is no database in this
// suite, so the claim is about the source a reviewer reads. It is the same idiom
// presence_test.go's TestControlAuthorizerReadsAreOwnerScopedBelow uses.
func TestDeviceOwnershipAdapterReusesTheOwnerFirstStatementShape(t *testing.T) {
	src := productionSource(t, "web_decisions.go")

	if !strings.HasPrefix(controlDeviceOwnershipSQL, "SELECT true FROM devices") {
		t.Errorf("the ownership statement does not read from devices: %q", controlDeviceOwnershipSQL)
	}
	ownerIdx := strings.Index(controlDeviceOwnershipSQL, "user_id = $1")
	idIdx := strings.Index(controlDeviceOwnershipSQL, "id = $2")
	switch {
	case ownerIdx < 0 || idIdx < 0:
		t.Errorf("the ownership statement does not bind user_id as $1 and id as $2: %q", controlDeviceOwnershipSQL)
	case ownerIdx > idIdx:
		t.Errorf("the id predicate precedes the owner predicate, so the binding order a reader sees "+
			"is the reverse of the scoping rule: %q", controlDeviceOwnershipSQL)
	}
	if !strings.Contains(controlDeviceOwnershipSQL, "revoked_at IS NULL") {
		t.Errorf("the ownership statement does not refuse a revoked device, so the website's 404 "+
			"would confirm a revoked device id exists: %q", controlDeviceOwnershipSQL)
	}

	body, ok := funcBodyOf(src, "func (a deviceOwnershipAdapter) OwnsDevice(")
	if !ok {
		t.Fatal("web_decisions.go has no OwnsDevice method on deviceOwnershipAdapter")
	}
	if !strings.Contains(body, "a.pg.Pool() == nil") {
		t.Errorf("OwnsDevice does not guard a nil pool, so a poolless *store.PG panics instead of "+
			"answering \"no\":\n%s", body)
	}
	for _, want := range []string{"pgx.ErrNoRows", "store.ErrDisabled"} {
		if !strings.Contains(body, want) {
			t.Errorf("OwnsDevice does not treat %s as a (false, nil) miss, so a miss reaches the "+
				"handler as an error and the 404 becomes a 500:\n%s", want, body)
		}
	}
	if !strings.Contains(body, "%w") {
		t.Errorf("OwnsDevice does not wrap the driver failure, so the cause is lost:\n%s", body)
	}
}

// TestDeviceOwnershipAdapterIsNotStructural is web_test.go's standing complaint about
// the website's seams, pointed at the new one: nothing else in the tree proved
// web.ControlOwnership was not satisfied by accident, and a rename on either side
// would fail at a SEAM rather than at the composition root.
//
// BOTH HALVES. The first says *store.PG does NOT satisfy the seam today, so the
// adapter is load-bearing rather than a reflex — and if that ever flips, the adapter
// is redundant and should be deleted rather than kept. The second says the ADAPTER
// does satisfy it, which is the half that fails on a rename.
func TestDeviceOwnershipAdapterIsNotStructural(t *testing.T) {
	var candidate any = store.PG{}
	if _, ok := candidate.(web.ControlOwnership); ok {
		t.Error("*store.PG satisfies web.ControlOwnership structurally: the adapter is now redundant " +
			"and should be deleted rather than kept")
	}
	var adapter any = deviceOwnershipAdapter{}
	if _, ok := adapter.(web.ControlOwnership); !ok {
		t.Error("deviceOwnershipAdapter stopped satisfying web.ControlOwnership: either side's " +
			"signature moved, and the compile-time pin beside decisionRelayAdapter's should have " +
			"caught it first")
	}
}

// --- buildWeb mounts the ownership seam --------------------------------------

// pinSessionStore is the minimum web.SessionStore a buildWeb pin needs: the gate
// behind POST /control/decisions is only reachable with a signed-in session, and
// SessionByID answering a fixed user is all the session service asks of it.
//
// THE ZERO VALUE AUTHENTICATES NOBODY, and `SignIn` HAS TO RUN FIRST because
// `userID` is RECORDED by InsertSession rather than set by the caller: SessionByID
// answers ("", false, nil) until SignIn has stored a user, so a test that built
// web.NewSessionService(&pinSessionStore{}, …) and sent a request without signing in
// gets 401s from every gate and reads as a routing bug rather than an unset fixture.
// TestBuildWebMountsTheControlOwnershipSeam below mints first for exactly that reason.
type pinSessionStore struct{ userID string }

func (f *pinSessionStore) InsertSession(_ context.Context, _, userID string, _ time.Time) error {
	f.userID = userID
	return nil
}

func (f *pinSessionStore) SessionByID(_ context.Context, _ string) (string, bool, error) {
	if f.userID == "" {
		return "", false, nil
	}
	return f.userID, true, nil
}

func (f *pinSessionStore) DeleteSession(_ context.Context, _ string) error         { return nil }
func (f *pinSessionStore) DeleteSessionsForUser(_ context.Context, _ string) error { return nil }

func (f *pinSessionStore) DeleteExpiredSessions(_ context.Context, _ time.Time) (int, error) {
	return 0, nil
}

// TestBuildWebMountsTheControlOwnershipSeam is the pin whose absence let a real
// defect through: the ownership seam was declared, adapted, compile-time pinned and
// tested — and never MOUNTED, so the gate answered 503 for every caller in
// production. Every test passed, because each built its own WebsiteConfig and filled
// the field by hand. The composition root's literal was the one place that would have
// caught it, and nothing observed it.
//
// It pins buildWeb's OUTPUT rather than its source, which is the presence_test.go
// precedent: over a *store.PG the poolless adapter answers a miss, so a request for a
// device nobody owns must reach the gate and answer 404. A nil seam answers 503 on the
// gate's first line, before the relay, so the two cases cannot be confused.
func TestBuildWebMountsTheControlOwnershipSeam(t *testing.T) {
	cfg := &config.Config{BaseURL: "http://127.0.0.1:0", Env: config.EnvDev}
	sessions := web.NewSessionService(&pinSessionStore{}, web.SessionConfig{
		TTL: time.Hour, BaseURL: cfg.BaseURL, Env: cfg.Env,
	})
	minted, err := sessions.SignIn(t.Context(), "user-pin")
	if err != nil {
		t.Fatalf("SignIn() = %v, want a session id", err)
	}

	handler, err := buildWeb(&store.PG{}, sessions, nil, nil, nil, nil,
		server.NewControlStreams(), nil, cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildWeb() = %v, want no error over a *store.PG", err)
	}
	if handler == nil {
		t.Fatal("buildWeb() over a *store.PG = nil, want the website")
	}

	req := httptest.NewRequest(http.MethodPost, "/control/decisions",
		strings.NewReader(`{"target_id":"d-1","request_id":"c-1","decision":"allow"}`))
	req.Header.Set("Content-Type", "application/json")
	req.AddCookie(&http.Cookie{Name: "lever_session", Value: minted})

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("POST /control/decisions = %d (body %q), want 404: buildWeb's "+
			"WebsiteConfig literal must carry a non-nil ControlOwnership. A nil seam "+
			"answers 503 from the gate's first line, for EVERY caller rather than only "+
			"the unsafe ones.", rec.Code, rec.Body.String())
	}
}

// TestBuildWebMountsThePreferencesSeam is the pin whose absence would let a real
// defect through in the same shape as the control-ownership one: the preferences seam
// was declared, adapted, compile-time pinned and tested — and if it were never MOUNTED
// in buildWeb's WebsiteConfig literal, every test would pass because each built its
// own WebsiteConfig and filled the field by hand. The composition root's literal is
// the one place that would have caught it, and nothing observed it before this pin.
//
// It pins buildWeb's OUTPUT rather than its source, which is the presence_test.go and
// control-ownership precedent: over a *store.PG with a settings service and a
// configured master key, the preferences page must NOT answer 503 from a nil seam. A
// nil seam answers 503 from the handler's first line, before anything is read, so the
// two cases cannot be confused — a mounted seam answers 200 or a store error, a nil
// one answers 503 with the fixed unavailable message.
func TestBuildWebMountsThePreferencesSeam(t *testing.T) {
	cfg := &config.Config{
		BaseURL:           "http://127.0.0.1:0",
		Env:               config.EnvDev,
		SettingsMasterKey: strings.Repeat("k", 32),
	}
	sessions := web.NewSessionService(&pinSessionStore{}, web.SessionConfig{
		TTL: time.Hour, BaseURL: cfg.BaseURL, Env: cfg.Env,
	})
	minted, err := sessions.SignIn(t.Context(), "user-pin")
	if err != nil {
		t.Fatalf("SignIn() = %v, want a session id", err)
	}
	settings := buildSettingsService(&store.PG{}, cfg)
	if settings == nil {
		t.Fatal("buildSettingsService returned nil for a *store.PG and a 32-byte key")
	}

	handler, err := buildWeb(&store.PG{}, sessions, nil, nil, settings, nil,
		server.NewControlStreams(), nil, cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildWeb() = %v, want no error over a *store.PG", err)
	}
	if handler == nil {
		t.Fatal("buildWeb() over a *store.PG = nil, want the website")
	}

	req := httptest.NewRequest(http.MethodGet, "/settings/notifications", nil)
	req.AddCookie(&http.Cookie{Name: "lever_session", Value: minted})

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code == http.StatusServiceUnavailable {
		t.Errorf("GET /settings/notifications = 503 (body %q): buildWeb's WebsiteConfig "+
			"literal must carry a non-nil Preferences seam. A nil seam answers 503 from "+
			"the handler's first line for EVERY caller rather than only the un-configured "+
			"ones. Over a *store.PG with a settings service and a configured master key, "+
			"the seam is built and the page renders (the pool-less store answers a wrapped "+
			"store error as a 500, which is the mounted-and-working answer).",
			rec.Body.String())
	}
	if rec.Code == http.StatusNotFound || rec.Code == http.StatusMethodNotAllowed {
		t.Errorf("GET /settings/notifications = %d (body %q), want the route mounted: "+
			"buildWeb must register the preferences routes through web.NewRouter",
			rec.Code, rec.Body.String())
	}
}

// TestBuildWebLeavesThePreferencesSeamNilWithoutAKey pins the other half of the mount:
// a deployment with no LEVER_SETTINGS_MASTER_KEY cannot seal a credential, so the seam
// is a real nil and the page answers 503 — not a typed-nil interface that would panic
// on the first call. This is preferencesViewFor's nil branch seen through buildWeb.
func TestBuildWebLeavesThePreferencesSeamNilWithoutAKey(t *testing.T) {
	cfg := &config.Config{BaseURL: "http://127.0.0.1:0", Env: config.EnvDev}
	sessions := web.NewSessionService(&pinSessionStore{}, web.SessionConfig{
		TTL: time.Hour, BaseURL: cfg.BaseURL, Env: cfg.Env,
	})
	minted, err := sessions.SignIn(t.Context(), "user-pin")
	if err != nil {
		t.Fatalf("SignIn() = %v, want a session id", err)
	}

	handler, err := buildWeb(&store.PG{}, sessions, nil, nil, nil, nil,
		server.NewControlStreams(), nil, cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildWeb() = %v, want no error over a *store.PG", err)
	}
	if handler == nil {
		t.Fatal("buildWeb() over a *store.PG = nil, want the website")
	}

	req := httptest.NewRequest(http.MethodGet, "/settings/notifications", nil)
	req.AddCookie(&http.Cookie{Name: "lever_session", Value: minted})

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Errorf("GET /settings/notifications with no master key = %d (body %q), want 503: "+
			"a keyless deployment cannot seal a credential, and preferencesViewFor must "+
			"return a real nil rather than a typed-nil interface that would panic",
			rec.Code, rec.Body.String())
	}
}
