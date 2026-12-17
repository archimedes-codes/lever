// Scope tests: the vocabulary a route names and a token carries, and the two
// failure arms the middleware gained with it — 403 for a token whose scope does
// not cover the requirement, 503 for a route that declares none.
//
// Stdlib testing only and no database, like the rest of this package: the
// middleware is driven directly with a fake verifier and a resolver closure, so
// none of this needs a router, a store or chi. That property is what the
// ScopeResolver callback exists to preserve.
package auth

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestScopeDeviceIsTheDefault(t *testing.T) {
	// The value is on the wire in a WWW-Authenticate scope attribute and in
	// whatever a future clients-side allow-list records, so it is pinned rather
	// than derived from the constant.
	if ScopeDevice != "lever:device" {
		t.Errorf("ScopeDevice = %q, want %q", ScopeDevice, "lever:device")
	}
}

func TestScopeSyncIsTheSecondMember(t *testing.T) {
	// Pinned for the same reason ScopeDevice is, and because internal/store spells
	// the same string a second time as defaultSyncScope — a package that may not
	// import this one — so a drift between the two fails no build and hands a
	// device minted with the sync scope a value the verifier's constant cannot
	// match. TestDefaultSyncScope in internal/store is the other half of the pin.
	if ScopeSync != "lever:sync" {
		t.Errorf("ScopeSync = %q, want %q: it must stay byte-identical to store's "+
			"defaultSyncScope, or a device holding the sync scope is unmatchable against "+
			"the constant the verifier compares it to", ScopeSync, "lever:sync")
	}

	// AND IT IS A DIFFERENT STRING, which is the whole reason it is a second constant
	// rather than an alias: ScopeSet.Covers is exact case-sensitive equality, so an
	// alias would make a {ScopeDevice, ScopeSync} requirement cover one value twice
	// and a route that names both would admit nothing it did not already admit.
	if ScopeSync == ScopeDevice {
		t.Errorf("ScopeSync = ScopeDevice = %q: the vocabulary would have one member "+
			"under two names, and a route requiring both would be a route requiring one",
			ScopeDevice)
	}
}

func TestScopeSetCoversIsExactAndCaseSensitive(t *testing.T) {
	// RFC 6749 §3.3: a scope is "a list of space-delimited, case-sensitive
	// strings". Exact equality is the whole rule — no prefix match, no
	// wildcards, no trimming — because a looser comparison silently widens what
	// a token may do.
	tests := []struct {
		name string
		set  ScopeSet
		give string
		want bool
	}{
		{"exact match", ScopeSet{ScopeDevice}, ScopeDevice, true},
		{"match is one of several", ScopeSet{"a", ScopeDevice, "b"}, ScopeDevice, true},
		{"trailing space is not the same string", ScopeSet{ScopeDevice}, ScopeDevice + " ", false},
		{"leading space is not the same string", ScopeSet{ScopeDevice}, " " + ScopeDevice, false},
		{"case is significant", ScopeSet{ScopeDevice}, "LEVER:DEVICE", false},
		{"a longer string is not a match", ScopeSet{"lever:device:admin"}, ScopeDevice, false},
		// The direction that actually proves no prefix matching: the SET holds
		// the shorter string and the candidate extends it. A prefix comparison
		// would wave this through, and it is exactly how "lever:device" would
		// come to cover "lever:device:admin".
		{"a prefix of a required scope is not a match", ScopeSet{"lever"}, ScopeDevice, false},
		{"empty set covers nothing", ScopeSet{}, ScopeDevice, false},
		{"empty set covers the empty string", ScopeSet{}, "", false},
		{"nil set covers nothing", nil, ScopeDevice, false},
		// THE TWO ROWS THE SYNC ROUTE WIDENING RESTS ON. A route that accepts both
		// members must cover a device holding EITHER one — that is what makes the
		// widening additive rather than a lockout of every device that exists.
		{"a widened set covers its first member", ScopeSet{ScopeDevice, ScopeSync}, ScopeDevice, true},
		{"a widened set covers its second member", ScopeSet{ScopeDevice, ScopeSync}, ScopeSync, true},
		// AND THE NEGATIVE THAT CLOSES THE OUT-OF-SCOPE ITEM: a device cannot hold
		// two scopes, so a space-delimited PAIR as the CANDIDATE is covered by
		// NOTHING. Covers compares the whole string, which is the exact single-string
		// case the research probed and the reason a list-valued devices.scope is a
		// separate decision rather than something a widened route set can deliver.
		{"a space-delimited pair is covered by nothing",
			ScopeSet{ScopeDevice, ScopeSync}, ScopeDevice + " " + ScopeSync, false},
		{"a space-delimited pair is not a member of a widened set either",
			ScopeSet{ScopeDevice + " " + ScopeSync}, ScopeDevice, false},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.set.Covers(tc.give); got != tc.want {
				t.Errorf("ScopeSet(%q).Covers(%q) = %v, want %v", []string(tc.set), tc.give, got, tc.want)
			}
		})
	}
}

func TestScopeSetStringIsSpaceJoined(t *testing.T) {
	// RFC 6750 §3.1's scope attribute is a space-delimited list, and this is the
	// rendering that goes into a WWW-Authenticate header, so the join separator
	// is load-bearing rather than cosmetic.
	if got := (ScopeSet{"a", "b"}).String(); got != "a b" {
		t.Errorf("ScopeSet{\"a\",\"b\"}.String() = %q, want %q", got, "a b")
	}
	if got := (ScopeSet{ScopeDevice}).String(); got != ScopeDevice {
		t.Errorf("single-element String() = %q, want %q", got, ScopeDevice)
	}
	// An empty set renders "", not "<empty>" or a placeholder a parser could
	// mistake for a real scope name.
	if got := (ScopeSet{}).String(); got != "" {
		t.Errorf("empty ScopeSet.String() = %q, want %q", got, "")
	}
	if got := (ScopeSet(nil)).String(); got != "" {
		t.Errorf("nil ScopeSet.String() = %q, want %q", got, "")
	}
}

// scopeTestVerifier is the injected TokenVerifier for the middleware tests
// below. It exists because the scope arms are decided by the DEVICE the
// verifier returns, and pinning that one field directly keeps these tests off
// the fake store's claim path — which pairing_service_test.go covers end to end.
type scopeTestVerifier struct{ device Device }

func (v scopeTestVerifier) VerifyDeviceToken(context.Context, string) (Device, error) {
	return v.device, nil
}

// scopeTestResolver is the injected ScopeResolver. needed and ok are the two
// halves the middleware branches on: ok false is "this route declares nothing".
type scopeTestResolver struct {
	needed ScopeSet
	ok     bool
	// got records the request pointers handed in, so a test can assert the
	// middleware passed the request through untouched.
	got []*http.Request
}

func (r *scopeTestResolver) resolve(req *http.Request) (ScopeSet, bool) {
	r.got = append(r.got, req)
	return r.needed, r.ok
}

func TestRequireDeviceTokenAnswersInsufficientScopeWith403(t *testing.T) {
	// The device authenticates — the verifier is happy — but the route asks for
	// a scope the token does not carry. That is 403, not 401: the credential is
	// valid, it simply is not authorised for this route.
	v := scopeTestVerifier{device: Device{ID: "dev-1", Name: "laptop", Scope: "other"}}
	resolver := &scopeTestResolver{needed: ScopeSet{"devices:read"}, ok: true}

	handler := RequireDeviceToken(v, resolver.resolve)(http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))

	req := httptest.NewRequest(http.MethodGet, "/v1/devices/current", nil)
	req.Header.Set("Authorization", "Bearer lever_dev_0123456789abcdef")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403 (body %q)", rec.Code, rec.Body.String())
	}
	if got, want := rec.Body.String(), `{"error":"insufficient scope"}`; got != want {
		t.Errorf("body = %s, want %s", got, want)
	}

	// RFC 6750 §3.1: insufficient_scope is the error code, and the scope
	// attribute carries the SERVER'S REQUIREMENT — what the route needed — not
	// the token's holdings. Getting that backwards tells the client to go and
	// acquire the scope it already has.
	auth := rec.Header().Get("WWW-Authenticate")
	if !strings.Contains(auth, `error="insufficient_scope"`) {
		t.Errorf("WWW-Authenticate = %q, want it to carry error=\"insufficient_scope\"", auth)
	}
	if !strings.Contains(auth, `scope="devices:read"`) {
		t.Errorf("WWW-Authenticate = %q, want scope=\"devices:read\" — the REQUIRED set, not the token's \"other\"", auth)
	}
	if strings.Contains(auth, `"other"`) {
		t.Errorf("WWW-Authenticate = %q leaks the token's own scope; the attribute is the server's requirement", auth)
	}

	// The resolver was asked with the request itself, which is the whole reason
	// ScopeResolver takes an *http.Request rather than a pattern string.
	if len(resolver.got) != 1 {
		t.Fatalf("resolver was called %d times, want once", len(resolver.got))
	}
	if resolver.got[0] == nil || resolver.got[0].URL.Path != "/v1/devices/current" {
		t.Errorf("resolver received %v, want the request itself", resolver.got[0])
	}
}

func TestRequireDeviceTokenAnswersServiceUnavailableWhenScopeIsUndeclared(t *testing.T) {
	// ok == false means the route declared no requirement. That is a server-side
	// gap, never a grant: treating it as "no requirement, let everything in"
	// would make every un-declared protected route public.
	v := scopeTestVerifier{device: Device{ID: "dev-1", Name: "laptop", Scope: ScopeDevice}}
	resolver := &scopeTestResolver{needed: ScopeSet{}, ok: false}

	handler := RequireDeviceToken(v, resolver.resolve)(http.HandlerFunc(
		func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) }))

	req := httptest.NewRequest(http.MethodGet, "/v1/devices/current", nil)
	req.Header.Set("Authorization", "Bearer lever_dev_0123456789abcdef")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 (body %q)", rec.Code, rec.Body.String())
	}
	if got, want := rec.Body.String(), `{"error":"route scope is not declared"}`; got != want {
		t.Errorf("body = %s, want %s", got, want)
	}
	// No route pattern in the body: it is server internals, and writeAuthError's
	// contract is a fixed string only.
	if strings.Contains(rec.Body.String(), "/v1/devices") {
		t.Errorf("body %q leaks the route pattern", rec.Body.String())
	}
	// A missing declaration is not an authentication failure, so the header that
	// says "present credentials" must not be set.
	if got := rec.Header().Get("WWW-Authenticate"); got != "" {
		t.Errorf("WWW-Authenticate = %q, want none on a 503", got)
	}
}

func TestInsufficientScopeOmitsTheAttributeWhenTheRequirementIsEmpty(t *testing.T) {
	// The DECISION that an empty declared scope is refused is pinned in
	// pairing_test.go. This is the cosmetic consequence of it: RFC 6750 §3.1's
	// scope attribute is a token-scope grammar of one or more scope-name tokens,
	// so `scope=""` is not a valid rendering of "no requirement" — an empty
	// value would parse as one empty scope name. The attribute is therefore
	// conditional while error="insufficient_scope" is not.
	//
	// Present when the requirement is not empty, absent when it is, and the same
	// 403 and the same body either way: the guard is on the HEADER, never on the
	// decision.
	tests := []struct {
		name     string
		required ScopeSet
	}{
		{"an empty set renders no scope attribute", ScopeSet{}},
		{"a nil set renders no scope attribute", nil},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			insufficientScope(rec, tc.required)

			if rec.Code != http.StatusForbidden {
				t.Errorf("status = %d, want 403 (body %q)", rec.Code, rec.Body.String())
			}
			if got, want := rec.Body.String(), `{"error":"insufficient scope"}`; got != want {
				t.Errorf("body = %s, want %s — the body does not change with the requirement", got, want)
			}
			auth := rec.Header().Get("WWW-Authenticate")
			if !strings.Contains(auth, `error="insufficient_scope"`) {
				t.Errorf("WWW-Authenticate = %q, want it to keep error=\"insufficient_scope\"", auth)
			}
			if strings.Contains(auth, "scope=") {
				t.Errorf("WWW-Authenticate = %q, want no scope= attribute: an empty value is not valid token-scope grammar", auth)
			}
		})
	}

	// The other direction, so "always omit" would not pass either.
	rec := httptest.NewRecorder()
	insufficientScope(rec, ScopeSet{"devices:read"})
	if auth := rec.Header().Get("WWW-Authenticate"); !strings.Contains(auth, `scope="devices:read"`) {
		t.Errorf("WWW-Authenticate = %q, want the non-empty requirement still rendered", auth)
	}
}

func TestRequireDeviceTokenWithNilResolverIsServiceUnavailable(t *testing.T) {
	// A nil resolver is a programming error, not a degrade. Unlike a nil
	// verifier — which becomes unconfiguredVerifier and feeds the 503 arm on
	// purpose — a nil resolver leaves every protected route unresolvable, so
	// constructing one must not panic in a request goroutine.
	handler := RequireDeviceToken(
		scopeTestVerifier{device: Device{ID: "dev-1", Scope: ScopeDevice}}, nil,
	)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/v1/devices/current", nil)
	req.Header.Set("Authorization", "Bearer lever_dev_0123456789abcdef")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusServiceUnavailable {
		t.Fatalf("status = %d, want 503 (body %q)", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "route scope is not declared") {
		t.Errorf("body = %q, want the undeclared-route message", rec.Body.String())
	}
}

func TestUnauthorizedHeaderIsUnchangedByScope(t *testing.T) {
	// The pin that stops the 403 work leaking into the 401 path. RFC 6750 §3.1
	// says the no-credential case carries no error code, so "no token
	// presented" must keep answering a bare Bearer with no attributes at all —
	// no error=, no scope=, nothing.
	handler := RequireDeviceToken(
		scopeTestVerifier{device: Device{ID: "dev-1", Scope: ScopeDevice}},
		func(*http.Request) (ScopeSet, bool) { return ScopeSet{ScopeDevice}, true },
	)(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	req := httptest.NewRequest(http.MethodGet, "/v1/devices/current", nil)
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401 (body %q)", rec.Code, rec.Body.String())
	}
	if got := rec.Header().Get("WWW-Authenticate"); got != "Bearer" {
		t.Errorf("WWW-Authenticate = %q, want exactly %q with no attributes", got, "Bearer")
	}
}
