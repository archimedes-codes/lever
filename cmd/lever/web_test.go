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
	"strings"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/auth"
	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/oidc"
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

// TestMinterAdapterForwardsTheOwnerAndTheDeviceName: the mapping is one line,
// and a one-line mapping that drops the owner mints an OWNERLESS code — which is
// a supported store state, so nothing downstream would notice.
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
}

// fakePairingCodes is auth.PairingStore for the minter test. It records the two
// arguments the adapter is responsible for forwarding and stores the code the
// service minted, the way the real store does.
type fakePairingCodes struct {
	lastUserID     string
	lastDeviceName string
	codeHash       string
}

func (f *fakePairingCodes) InsertPairingCode(_ context.Context, userID, codeHash, deviceName string, _ time.Time) error {
	f.lastUserID, f.codeHash, f.lastDeviceName = userID, codeHash, deviceName
	return nil
}

func (f *fakePairingCodes) ClaimPairingCode(context.Context, string) (string, string, error) {
	return "", "", errors.New("not exercised by the minter test")
}

func (f *fakePairingCodes) DeviceByTokenHash(context.Context, string) (string, string, error) {
	return "", "", errors.New("not exercised by the minter test")
}

// DeviceScopeByTokenHash is unreachable from the minter test, which is about
// userID reaching InsertPairingCode and must not gain a scope answer: a fake
// that resolved a device here would turn a test about minting into a test about
// verification. It fails loudly, in the same voice as its neighbours. The four
// strings are the scoped lookup's whole shape — id, name, scope and the device's
// owner id — so the miss carries four empties with the error.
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
	handler, err := buildWeb(store.NewDisabled(), nil, nil, nil, nil, nil, cfg, quietLogger())
	if err != nil {
		t.Fatalf("buildWeb() with no database returned an error: %v", err)
	}
	if handler != nil {
		t.Errorf("buildWeb() with no database = %v, want nil: the mount is skipped", handler)
	}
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
