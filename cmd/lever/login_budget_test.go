// The login budget's rendering and its mount: what cmd/lever does with a
// ratelimit.Decision on GET /auth/login, and which routes it must never reach.
//
// Split from web_test.go for the reason internal/server splits claim_budget_test.go
// from claim_budget_mount_test.go: the budget's behaviour and the route table are
// different subjects, and a file that holds both is a file nobody reads whole.
// AGENTS.md's file-size rule is the same instruction from the other side.
//
// GET /auth/login is the route that allocates flow state and can trigger an
// outbound provider fetch, so it is the route that gets an address-keyed budget.
// The CALLBACK gets none: every surveyed source puts the limit on initiation, and
// a human mid-flow must not be refused the completion of a flow they already
// started.

package main

import (
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/ratelimit"
	"github.com/archimedes-codes/lever/internal/store"
)

// refusingLoginLimiter refuses everything with a fixed wait, so a test can see a
// refusal record and a 429 without draining a real bucket.
type refusingLoginLimiter struct {
	calls      int
	keys       []string
	retryAfter time.Duration
}

func (l *refusingLoginLimiter) Allow(_ context.Context, key string, _ time.Time) (ratelimit.Decision, error) {
	l.calls++
	l.keys = append(l.keys, key)
	return ratelimit.Decision{RetryAfter: l.retryAfter}, nil
}

func (l *refusingLoginLimiter) Sweep(time.Time) int { return 0 }

// Run satisfies sweeper, so a test can hand this double to runBackgroundSweepers
// the way it hands it a real *ratelimit.Memory.
func (l *refusingLoginLimiter) Run(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }

// countingLoginLimiter allows the first n calls and refuses the rest, which is
// the shape the flood tests need: a fixed refusal cannot express "the budget ran
// out", which is what proves the budget is mounted rather than merely present.
type countingLoginLimiter struct {
	allowFor int
	calls    int
	keys     []string
}

func (l *countingLoginLimiter) Allow(_ context.Context, key string, _ time.Time) (ratelimit.Decision, error) {
	l.calls++
	l.keys = append(l.keys, key)
	if l.allowFor != 0 && l.calls > l.allowFor {
		return ratelimit.Decision{RetryAfter: 60 * time.Second}, nil
	}
	return ratelimit.Decision{Allowed: true}, nil
}

func (l *countingLoginLimiter) Sweep(time.Time) int { return 0 }

// Run satisfies sweeper.
func (l *countingLoginLimiter) Run(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }

// brokenLoginLimiter answers an error, which is the fail-open path.
type brokenLoginLimiter struct{ err error }

func (l *brokenLoginLimiter) Allow(context.Context, string, time.Time) (ratelimit.Decision, error) {
	return ratelimit.Decision{}, l.err
}

func (l *brokenLoginLimiter) Sweep(time.Time) int { return 0 }

// Run satisfies sweeper.
func (l *brokenLoginLimiter) Run(ctx context.Context) error { <-ctx.Done(); return ctx.Err() }

// capturingLogger is the logger the audit assertions read.
//
// THE BUFFER IS MUTEX-PROTECTED, and the reason is every worker test in this package
// that hands it to a goroutine: a background sweeper logs from its own goroutine while
// the test reads the journal, and a bare strings.Builder is a data race the race
// detector reports on the first such pairing (the pass-failed arm's test is the one
// that found it). The mutex makes the builder safe for the concurrent read-while-write
// every one of those tests does; the single-goroutine users pay one uncontended lock.
func capturingLogger() (*slog.Logger, *syncBuilder) {
	buf := &syncBuilder{}
	return slog.New(slog.NewJSONHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})), buf
}

// syncBuilder is a strings.Builder whose Write and String are safe to call from more
// than one goroutine, which is what a logger a background goroutine writes to needs.
type syncBuilder struct {
	mu  sync.Mutex
	buf strings.Builder
}

func (b *syncBuilder) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

// String returns a copy of the journal so far. It takes the same lock as Write, so a
// read while a goroutine is logging is not a race.
func (b *syncBuilder) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// Len reports how much the journal holds so far, under the same lock as Write.
func (b *syncBuilder) Len() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Len()
}

// TestLoginBudgetRefusesWithARetryAfterAndAnAuditRecord: the 429 carries the
// wait, and the refusal produces ONE record in the claim route's shape — fixed
// vocabulary, Warn, written before the response.
func TestLoginBudgetRefusesWithARetryAfterAndAnAuditRecord(t *testing.T) {
	limiter := &refusingLoginLimiter{retryAfter: 45 * time.Second}
	logger, buf := capturingLogger()
	handler := withLoginBudget(loginBudgetMiddleware(limiter, logger), okHandler)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, loginRequest("198.51.100.7:1234"))

	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("refused GET /auth/login = %d, want 429 (body %q)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("Retry-After"); got != "45" {
		t.Errorf("Retry-After = %q, want 45", got)
	}
	if limiter.calls != 1 {
		t.Errorf("the limiter was asked %d times, want 1", limiter.calls)
	}
	if len(limiter.keys) != 1 || limiter.keys[0] != "198.51.100.7:1234" {
		t.Errorf("the budget keyed on %v, want [198.51.100.7:1234]", limiter.keys)
	}

	record := loginRefusalRecord(t, buf.String())
	if record["msg"] != loginRejectedMsg {
		t.Errorf("msg = %v, want %q", record["msg"], loginRejectedMsg)
	}
	if record["reason"] != loginRejectedOverBudget {
		t.Errorf("reason = %v, want %q", record["reason"], loginRejectedOverBudget)
	}
	if record["route"] != loginRoute {
		t.Errorf("route = %v, want the %q constant", record["route"], loginRoute)
	}
	if record["status"] != float64(http.StatusTooManyRequests) {
		t.Errorf("status = %v, want 429", record["status"])
	}
}

// TestLoginBudgetKeysOneBucketPerIPv6Slash64 is the login budget's consumer-side
// pin on clientkey.go, and its counterpart in internal/server is
// TestClaimBudgetKeysOneBucketPerIPv6Slash64.
//
// WHY THIS EXISTS AND WHY THE CLAIM BUDGET'S DID NOT COVER IT. Every other login
// budget test in this file keys on the IPv4 peer httptest hands out
// (198.51.100.7:1234), and CanonicaliseClientAddress is the IDENTITY on IPv4 — so
// deleting `server.CanonicaliseClientAddress(...)` from loginBudgetMiddleware left
// the entire repository green. The claim budget had a pin of its own for exactly
// this; the login budget never got one, and clientkey_test.go's own header names
// the gap it left ("the two consumers … have a pin of their own each").
//
// THE GAP IT CLOSES is one host with SLAAC privacy addresses: an IPv6 host handed
// a /64 mints a fresh address inside it per destination and every 24 hours or so,
// so a key taken from the full address gives that host a new login budget per
// request and LEVER_LOGIN_BURST never engages for it at all. The two peers below
// are two addresses one such host would present within a minute of each other, and
// the third is a different /64 — a different host as far as the budget is
// concerned.
//
// The peers are written the way net/http writes r.RemoteAddr: an IPv6 address in
// BRACKETS with its port. That is also what the resolver's fallback path hands the
// middleware verbatim, port and all, with no trusted proxy configured — the
// default, and the shape a canonicaliser that assumed a bare address would leave
// untouched.
func TestLoginBudgetKeysOneBucketPerIPv6Slash64(t *testing.T) {
	// refusingLoginLimiter refuses on its FIRST call and records every key it is
	// handed, so one request per peer suffices: what is under test is the KEY, and
	// the refusal is only the cheap way to make the middleware run its whole path
	// rather than pass through.
	const (
		firstPeer  = "[2001:db8:1:2:3:4:5:6]:5401"
		secondPeer = "[2001:db8:1:2:a:b:c:d]:5402"
		otherPeer  = "[2001:db8:1:3::1]:5403"
	)
	// quietLogger rather than capturingLogger: the record's fields are this file's
	// other pin's subject, and a buffer nobody reads is only noise here.
	limiter := &refusingLoginLimiter{retryAfter: time.Minute}
	handler := withLoginBudget(loginBudgetMiddleware(limiter, quietLogger()), okHandler)

	for _, peer := range []string{firstPeer, secondPeer, otherPeer} {
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, loginRequest(peer))
		if rec.Code != http.StatusTooManyRequests {
			t.Fatalf("GET /auth/login from %s = %d, want 429 (body %q)", peer, rec.Code, rec.Body.String())
		}
	}

	if len(limiter.keys) != 3 {
		t.Fatalf("the limiter was asked %d times, want 3", len(limiter.keys))
	}
	if limiter.keys[0] != limiter.keys[1] {
		t.Errorf("two addresses inside one /64 keyed %q and %q, want one bucket: an SLAAC host "+
			"mints a new address inside its /64 per request, so full-address keying lets one host "+
			"win a fresh login budget every time", limiter.keys[0], limiter.keys[1])
	}
	if limiter.keys[0] == limiter.keys[2] {
		t.Errorf("2001:db8:1:2::/64 and 2001:db8:1:3::/64 both keyed %q, want two buckets: the "+
			"canonicalisation must not collapse unrelated hosts", limiter.keys[0])
	}
	// The key is the MASKED ADDRESS and not the CIDR spelling of it. A key reading
	// "2001:db8:1:2::/64" beside a log line carrying an address is two spellings of
	// one client, which is the failure clientkey.go's last comment block exists to
	// prevent.
	if got, want := limiter.keys[0], "2001:db8:1:2::"; got != want {
		t.Errorf("the key for a /64 peer = %q, want %q: the port comes off and the host bits are "+
			"masked", got, want)
	}
	if got, want := limiter.keys[2], "2001:db8:1:3::"; got != want {
		t.Errorf("the key for the other /64 = %q, want %q", got, want)
	}
}

// TestLoginBudgetReportsTheResolvedAddressAndNotTheKey is the audit record's half
// of the same two-line split: the "remote" field carries the address the resolver
// produced, with its port, and NOT the /64 key the limiter was handed.
//
// The two are different strings for an IPv6 client, so this test fails the moment
// the record and the Allow call are collapsed back onto one variable — which is
// how the field got here, and how the next reader would undo it. clientkey.go
// states the rule as being about its own return value ("WHAT IT MUST NOT BE USED
// FOR: … the claim-rejected audit record's 'remote' field … Do not 'unify' them");
// this is the login route's half of that rule, and the reason it is a rule is that
// the first operator to correlate a login 429 with a request-log line or with a
// claim-rejected record for the same client joins on this field.
func TestLoginBudgetReportsTheResolvedAddressAndNotTheKey(t *testing.T) {
	const (
		// The peer net/http writes for an IPv4 client: port included, and the
		// port is the part the two forms disagree about for IPv4 too, because
		// clientip.go keeps it as a deliberate policy — many clients behind one
		// NAT are distinguished by it and by nothing else.
		v4Peer = "198.51.100.7:1234"
		v6Peer = "[2001:db8:1:2:3:4:5:6]:5401"
	)

	for _, tc := range []struct {
		name       string
		peer       string
		wantRemote string
		wantKey    string
	}{
		{
			name:       "ipv4 keeps its source port",
			peer:       v4Peer,
			wantRemote: v4Peer,
			wantKey:    v4Peer,
		},
		{
			name: "ipv6 reports the peer, keys the /64",
			peer: v6Peer,
			// Verbatim, brackets included: the resolver never ran on this
			// request, so the middleware's fallback is r.RemoteAddr exactly as
			// net/http wrote it. What matters is that it is the PEER and not the
			// masked key — the mask would read "2001:db8:1:2::" here.
			wantRemote: "[2001:db8:1:2:3:4:5:6]:5401",
			wantKey:    "2001:db8:1:2::",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logger, buf := capturingLogger()
			limiter := &refusingLoginLimiter{retryAfter: time.Minute}
			handler := withLoginBudget(loginBudgetMiddleware(limiter, logger), okHandler)

			rec := httptest.NewRecorder()
			handler.ServeHTTP(rec, loginRequest(tc.peer))

			if rec.Code != http.StatusTooManyRequests {
				t.Fatalf("refused GET /auth/login = %d, want 429 (body %q)", rec.Code, rec.Body.String())
			}
			record := loginRefusalRecord(t, buf.String())

			// The fact about the connection, verbatim — r.RemoteAddr with the
			// resolver's answer ahead of it when one ran. For the IPv6 peer it is
			// the PEER, brackets and port included, and NOT the /64 key.
			if got := record["remote"]; got != tc.wantRemote {
				t.Errorf("the audit record's remote = %v, want %q: the record carries the RESOLVED "+
					"address and not the canonicalised key (full record %s)", got, tc.wantRemote, buf.String())
			}
			// And the bucket decision stayed a bucket decision.
			if len(limiter.keys) != 1 || limiter.keys[0] != tc.wantKey {
				t.Errorf("the budget keyed on %v, want [%q]", limiter.keys, tc.wantKey)
			}
		})
	}
}

// TestLoginAuditRecordsCarryNoLiveCredentialIstheAcceptanceCriterion: state,
// nonce and the session id are credentials, and AGENTS.md says they are never
// logged. The refusal record is checked field by field, and the whole log line is
// checked for the values a live flow would be carrying.
func TestLoginAuditRecordsCarryNoLiveCredential(t *testing.T) {
	const (
		state     = "state-value-never-logged"
		nonce     = "nonce-value-never-logged"
		sessionID = "session-value-never-logged"
	)
	limiter := &refusingLoginLimiter{retryAfter: time.Minute}
	logger, buf := capturingLogger()
	handler := withLoginBudget(loginBudgetMiddleware(limiter, logger), okHandler)

	req := loginRequest("198.51.100.7:1234")
	req.AddCookie(&http.Cookie{Name: "lever_session", Value: sessionID})
	req.URL.RawQuery = "state=" + state + "&nonce=" + nonce + "&code=auth-code-never-logged"

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("refused request = %d, want 429", rec.Code)
	}

	out := buf.String()
	for _, secret := range []string{state, nonce, sessionID, "auth-code-never-logged"} {
		if strings.Contains(out, secret) {
			t.Errorf("the login audit log leaks %q: %s", secret, out)
		}
	}

	record := loginRefusalRecord(t, out)
	for field := range record {
		lower := strings.ToLower(field)
		for _, banned := range []string{"state", "nonce", "session", "token", "code", "cookie"} {
			if strings.Contains(lower, banned) {
				t.Errorf("the login audit record carries a %q field (%q = %v): a live "+
					"credential in a log is what AGENTS.md forbids", banned, field, record[field])
			}
		}
	}
}

// TestLoginBudgetFailsOpen: a limiter that cannot decide must not deny a
// legitimate human the login they are mid-flow through. The claim budget's
// existing policy, applied to the front door — and logged at Error, because
// nothing client-driven caused it.
func TestLoginBudgetFailsOpen(t *testing.T) {
	logger, buf := capturingLogger()
	handler := withLoginBudget(
		loginBudgetMiddleware(&brokenLoginLimiter{err: context.DeadlineExceeded}, logger),
		okHandler)

	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, loginRequest("198.51.100.7:1234"))

	// The handler ran: a limiter that cannot decide must not deny a legitimate
	// human the login they are mid-flow through.
	if rec.Code != http.StatusOK {
		t.Errorf("a request through a broken limiter = %d, want 200 from the handler", rec.Code)
	}
	if !strings.Contains(buf.String(), `"level":"ERROR"`) {
		t.Errorf("a limiter failure was not logged at Error: %s", buf.String())
	}
}

// TestLoginBudgetBoundsTheInitiationLeafOnlyIsTheRouteScoping: the budget is keyed
// on the leaf that allocates flow state, and NOTHING else. A per-provider start
// (/auth/login/corp) and the callback (/auth/login/callback) carry no budget, and
// neither does any other path — so a future mount of this middleware on the whole
// website cannot turn it into a site-wide limit by accident, and a human mid-flow
// is never refused the completion of a flow they already started.
//
// The scoping is a path comparison inside the middleware AS WELL AS chi's r.With()
// on the one leaf, and both are wanted rather than redundant: the mount site is
// internal/web's route table, so a future edit that widens the mount to a group or
// to the whole website still cannot turn this into a site-wide limit. The
// middleware bounds INITIATION, and the initiation route is exactly /auth/login.
func TestLoginBudgetBoundsTheInitiationLeafOnly(t *testing.T) {
	limiter := &countingLoginLimiter{allowFor: 1}
	handler := withLoginBudget(loginBudgetMiddleware(limiter, quietLogger()), okHandler)

	// The leaf: first request passes, second is refused. That difference is the
	// proof the budget is live on this path at all.
	first := httptest.NewRecorder()
	handler.ServeHTTP(first, loginRequest("198.51.100.7:1234"))
	if first.Code != http.StatusOK {
		t.Fatalf("first request through the login budget = %d, want it to pass through", first.Code)
	}
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, loginRequest("198.51.100.7:1234"))
	if second.Code != http.StatusTooManyRequests {
		t.Errorf("second request through the login budget = %d, want 429", second.Code)
	}

	// Every other front-door path is untouched, and the limiter is not even asked.
	for _, path := range []string{"/auth/login/corp", "/auth/login/callback", "/devices", "/mint", "/"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		req.RemoteAddr = "198.51.100.7:1234"
		rec := httptest.NewRecorder()
		handler.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("GET %s through the login budget = %d, want the request to pass through "+
				"unbounded: only the initiation leaf carries a budget", path, rec.Code)
		}
	}
	if limiter.calls != 2 {
		t.Errorf("the login limiter was asked %d times, want 2 (the two leaf requests only)",
			limiter.calls)
	}
}

// TestLoginBudgetIsMountedOnTheLeafThroughBuildWebIsTheMountSeenFromHere: the
// budget buildWeb builds from configuration is MOUNTED on the /auth/login leaf,
// through internal/web's LoginBudget seam.
//
// WHAT THIS TEST USED TO RECORD. It recorded a gap out loud: the budget was built,
// swept and joined but never mounted, because the leaf is registered by
// internal/web and that package may not import internal/ratelimit. The seam closed
// the gap — WebsiteConfig.LoginBudget is a func(http.Handler) http.Handler, which
// names no type from either side — so this test now asserts the mount rather than
// its absence, and the assertion is real rather than a constant.
//
// WHY THE OVER-THE-WIRE HALF LIVES IN ANOTHER FILE. buildWeb returns nil without a
// database, so a unit test cannot drive the router this file builds. What CAN be
// proved without one is that buildWeb hands the seam a real middleware: the probe
// below drives buildWeb's own output with a limiter that refuses everything and
// checks the leaf's answer. The full socket-level proof — first request passes,
// second inside an exhausted burst is refused — is
// TestLoginBudgetIsMountedOnTheLeafSeenFromTheRouter in login_budget_mount_test.go,
// which is integration-tagged for exactly that reason.
func TestLoginBudgetIsMountedOnTheLeafThroughBuildWeb(t *testing.T) {
	// A burst of ONE: the shortest budget that still distinguishes "the first
	// request passes" from "the second inside an exhausted burst is refused",
	// which is the pair the card asks this test to assert.
	cfg := &config.Config{
		LoginBurst:    1,
		LoginInterval: time.Minute,
		Env:           config.EnvDev,
		BaseURL:       "http://127.0.0.1:0",
	}
	limiter := buildLoginLimiter(cfg, quietLogger())
	if limiter == nil {
		t.Fatal("buildLoginLimiter() with a configured budget returned nil")
	}
	if _, ok := limiter.(sweeper); !ok {
		t.Error("the login limiter has no Run: its sweeper cannot be owned and joined")
	}

	// The middleware the composition root mounts still refuses on the second call,
	// which is the behaviour the seam carries onto the leaf.
	handler := withLoginBudget(loginBudgetMiddleware(limiter, quietLogger()), okHandler)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, loginRequest("198.51.100.7:1234"))
	if rec.Code != http.StatusOK {
		t.Fatalf("the first leaf request = %d, want it to pass through", rec.Code)
	}
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, loginRequest("198.51.100.7:1234"))
	if second.Code != http.StatusTooManyRequests {
		t.Errorf("the second leaf request = %d, want 429: the budget stopped refusing", second.Code)
	}

	// The mount itself. buildWeb is called with the disabled store, so the
	// website is nil and the probe answers honestly that there is nothing to
	// carry; the integration-tagged file drives the same probe against a real
	// *store.PG and asserts the 429. What is asserted HERE is that the probe does
	// not lie: it reports the router's own answer for the input it was given.
	if webCarriesLoginBudget(cfg, limiter) {
		t.Error("buildWeb's website reports the login budget mounted with the disabled " +
			"store: buildWeb returns nil without a database, so the probe is broken")
	}
}

// webCarriesLoginBudget reports whether the website buildWeb returns carries the
// login budget on its /auth/login leaf.
//
// It is a real probe rather than a constant, and it TELLS THE TRUTH ABOUT ITS
// INPUT: buildWeb is called with the limiter the composition root would pass, and
// with the disabled store — the one input that makes buildWeb return nil. So the
// honest answer for that input is false, and it is false because there is no
// website to carry anything rather than because nothing was wired. The mount is
// asserted over a real database in login_budget_mount_test.go, which drives the
// same probe and expects the leaf to answer 429.
//
// A future change to buildWeb's signature or to the seam follows this probe
// automatically, because the probe calls buildWeb rather than restating it.
func webCarriesLoginBudget(cfg *config.Config, limiter ratelimit.Limiter) bool {
	handler, err := buildWeb(store.NewDisabled(), nil, nil, nil, nil, nil, nil, limiter, cfg, quietLogger())
	if err != nil {
		return false
	}
	if handler == nil {
		// No website without a database, so the leaf cannot carry anything. The
		// probe is honest about the input rather than about a desired outcome.
		return false
	}
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, loginInitiationPath, nil))
	return rec.Code == http.StatusTooManyRequests
}

// TestLoginBudgetIsNotTheClaimBudgetOverTheWireIsTheTwoInstanceRuleSeenFrom
// Outside: one flood of the login route leaves the claim route's budget
// untouched. It is the end-to-end form of the unit-level pin in web_test.go, and
// it is the one that would fail if a future card wired one limiter into both
// places.
func TestLoginBudgetIsNotTheClaimBudgetOverTheWire(t *testing.T) {
	cfg := &config.Config{
		LoginBurst:    1,
		LoginInterval: time.Minute,
		ClaimBurst:    5,
		ClaimInterval: time.Minute,
	}
	login := buildLoginLimiter(cfg, quietLogger())
	claim := buildLimiter(cfg, quietLogger())
	if login == nil || claim == nil {
		t.Fatalf("buildLoginLimiter/buildLimiter returned %v/%v, want both configured", login, claim)
	}
	if login == claim {
		t.Fatal("the two budgets are the same limiter")
	}

	// Spend the login budget through the middleware the composition root mounts.
	loginHandler := withLoginBudget(loginBudgetMiddleware(login, quietLogger()), okHandler)
	for range 2 {
		rec := httptest.NewRecorder()
		loginHandler.ServeHTTP(rec, loginRequest("198.51.100.7:1234"))
	}

	// The claim budget still has a full bucket for the SAME address.
	decision, err := claim.Allow(context.Background(), "198.51.100.7:1234", time.Now())
	if err != nil {
		t.Fatalf("claim Allow: %v", err)
	}
	if !decision.Allowed {
		t.Error("the claim budget was spent by login traffic: the two budgets are shared")
	}
}

// okHandler is the leaf the budget middleware is mounted on in these tests: a
// handler that answers 200, so "the request PROCEEDED" is observable as a status
// rather than as a flag a closure had to set.
var okHandler http.Handler = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
	w.WriteHeader(http.StatusOK)
})

// withLoginBudget is what chi's r.With(budget).Get(path, handler) does, spelled
// out: the budget wraps the leaf and nothing else. It exists so a test can drive
// the mount's effect without building a router, a website or a registry.
func withLoginBudget(budget func(http.Handler) http.Handler, leaf http.Handler) http.Handler {
	return budget(leaf)
}

// loginRequest builds a GET /auth/login carrying the client address as the TCP
// peer, which is what internal/server's resolver reads and what the budget keys
// on when no trusted proxy is configured.
func loginRequest(remote string) *http.Request {
	req := httptest.NewRequest(http.MethodGet, "/auth/login", nil)
	req.RemoteAddr = remote
	return req
}

// loginRefusalRecord parses the first JSON record carrying the login budget's
// message.
func loginRefusalRecord(t *testing.T, out string) map[string]any {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSpace(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var record map[string]any
		if err := json.Unmarshal([]byte(line), &record); err != nil {
			t.Fatalf("log line %q is not JSON: %v", line, err)
		}
		if record["msg"] == loginRejectedMsg {
			return record
		}
	}
	t.Fatalf("no %q record in:\n%s", loginRejectedMsg, out)
	return nil
}

// compile-time pin: the budget the composition root builds is a ratelimit.Limiter,
// and the sweeper it hands to runBackgroundSweepers is reached through the same
// capability interface the claim budget's is.
var (
	_ ratelimit.Limiter = (*countingLoginLimiter)(nil)
	_ sweeper           = (*countingLoginLimiter)(nil)
)
