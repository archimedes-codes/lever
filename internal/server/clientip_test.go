// The trusted-peer client-address resolver, from both ends: the pure walk over
// an X-Forwarded-For list, and the middleware that hangs its result off a
// request context.
//
// It is clientip.go's mirror (AGENTS.md — "tests mirror their production file").
// The subject this file owns is the RULE, so the assertions are about which entry
// of a chain a resolver picks and which peer it refuses to believe. What the
// resolved address then becomes — the claim budget's key, the "remote" log field
// — is claim_budget_test.go's and middleware_test.go's subject, and each has a
// pin of its own.
//
// The three headers below are the ones chimw.RealIP read, and the whole point of
// this file is that lever no longer reads them unconditionally.
package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
)

// The peer httptest.NewRequest arrives from, which is what "the TCP peer" means in
// every test below unless one says otherwise.
const (
	// testPeerAddr is the peer WITH its port, the shape r.RemoteAddr carries and
	// the shape the resolver falls back to verbatim.
	testPeerAddr = "192.0.2.1:1234"
	// testPeerOnly is that peer with its port, for a prefix to be matched against.
	testPeerOnly = "192.0.2.1"
)

// trustedProxyPrefixes is the one allowlist every trusted test uses: the
// httptest peer's /24, plus one single address that stands in for a second hop.
func trustedProxyPrefixes() []netip.Prefix {
	return []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("203.0.113.7/32"),
	}
}

// resolvedWith runs one GET with the named headers through a resolver built from
// trusted, and returns the client address the handler saw.
func resolvedWith(t *testing.T, trusted []netip.Prefix, headers map[string]string) string {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	for name, value := range headers {
		req.Header.Set(name, value)
	}

	var seen context.Context
	resolveClientIP(trusted)(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = r.Context()
	})).ServeHTTP(httptest.NewRecorder(), req)

	if seen == nil {
		t.Fatal("the handler never ran, so there is no client address to assert on")
	}
	return ClientIPFrom(seen)
}

// resolvedThrough runs one request through an already-built middleware. It exists
// for the one test that needs the middleware to outlive the list it was built
// from, and keeps that test about the middleware rather than about construction.
func resolvedThrough(t *testing.T, mw func(http.Handler) http.Handler, headers map[string]string) string {
	t.Helper()

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	for name, value := range headers {
		req.Header.Set(name, value)
	}

	var seen context.Context
	mw(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = r.Context()
	})).ServeHTTP(httptest.NewRecorder(), req)

	if seen == nil {
		t.Fatal("the handler never ran, so there is no client address to assert on")
	}
	return ClientIPFrom(seen)
}

func TestClientIPFallsBackToTheTCPPeerWithNoTrustedProxies(t *testing.T) {
	// THE DEFAULT, AND THE SAFE DIRECTION. No allowlist means trust nothing, so
	// the answer is the peer the connection actually arrived on — and it carries
	// its port, because that is the bucket granularity the claim budget has
	// always had and a bare address would merge NATed clients into one bucket.
	if got, want := resolvedWith(t, nil, nil), testPeerAddr; got != want {
		t.Errorf("resolved client address with no trusted proxies = %q, want the peer %q port and all", got, want)
	}
}

func TestClientIPIgnoresEveryHeaderFromAnUntrustedPeer(t *testing.T) {
	// THE VULNERABILITY THIS FILE EXISTS TO CLOSE — one subtest per header rather
	// than one covering all three: each is a separate line an earlier reader
	// trusted, and a regression that re-enabled only one would still pass a test
	// that checked a single header.
	//
	// 203.0.113.9 is deliberately an address no allowlist here contains, so the
	// assertion cannot pass by an entry being believed for some other reason.
	for _, header := range []string{"X-Forwarded-For", "X-Real-IP", "True-Client-IP"} {
		t.Run(header, func(t *testing.T) {
			got := resolvedWith(t, nil, map[string]string{header: "203.0.113.9"})
			if got != testPeerAddr {
				t.Errorf("%s = %q from an untrusted peer, want the peer %q: the header renamed the client address",
					header, got, testPeerAddr)
			}
		})
	}
}

func TestClientIPIgnoresEveryHeaderEvenWithAnAllowlistThatDoesNotCoverThePeer(t *testing.T) {
	// The same rule with an allowlist PRESENT. Configuring some proxies does not
	// make the headers believable in general — only from a peer ON the list — so
	// a resolver that trusted them once any prefix was configured would be
	// strictly worse than no allowlist at all: an operator who added one hop
	// would have opened the spoofing back up for every other client.
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}

	for _, header := range []string{"X-Forwarded-For", "X-Real-IP", "True-Client-IP"} {
		t.Run(header, func(t *testing.T) {
			got := resolvedWith(t, trusted, map[string]string{header: "203.0.113.9"})
			if got != testPeerAddr {
				t.Errorf("%s = %q from a peer outside %v, want the peer %q", header, got, trusted, testPeerAddr)
			}
		})
	}
}

func TestClientIPAdoptsTheHeaderFromATrustedPeer(t *testing.T) {
	// The positive half, and the reason the allowlist exists: with the peer ON
	// the list, lever believes the part of the chain the peer appended.
	//
	// One entry, so the assertion is "the trusted peer adopted the header" rather
	// than "the trusted peer walked it". The walk is the next test's subject.
	//
	// The allowlist covers the peer httptest actually uses, which is what makes
	// this the trusted case at all: an allowlist that missed it would take the
	// untrusted path and the test would pass for the wrong reason.
	trusted := []netip.Prefix{netip.MustParsePrefix(testPeerOnly + "/32")}

	got := resolvedWith(t, trusted, map[string]string{"X-Forwarded-For": "203.0.113.9"})
	if got, want := got, "203.0.113.9"; got != want {
		t.Errorf("resolved client address from a trusted peer = %q, want the X-Forwarded-For entry %q", got, want)
	}
}

func TestClientIPWalksTheChainRightToLeft(t *testing.T) {
	// THE RULE nginx's real_ip_recursive, Caddy's trusted_proxies and chi v5.5.0's
	// ClientIPFromXFF all state: walk right-to-left, skip trusted peers, take the
	// FIRST address that is not one. The leftmost entry is the one a client
	// controls whenever any hop in the chain is trusted, so taking it is the
	// vulnerability rather than a shortcut.
	//
	// Each chain reads left-to-right as client -> public LB -> internal proxy ->
	// lever: the client sits leftmost and the trusted hops rightmost.
	table := []struct {
		name  string
		xff   string
		trust []netip.Prefix
		want  string
	}{
		{
			name:  "two trusted hops behind the client",
			xff:   "198.51.100.4, 192.0.2.9, 192.0.2.7",
			trust: trustedProxyPrefixes(),
			want:  "198.51.100.4",
		},
		{
			name:  "one trusted hop",
			xff:   "198.51.100.4, 192.0.2.7",
			trust: trustedProxyPrefixes(),
			want:  "198.51.100.4",
		},
		{
			// NOT reachable in the way this row used to claim: with no allowlist
			// the peer is not trusted, so lever never reads the header at all and
			// the answer is the peer. It stays in the table because the property
			// it pins is the one that matters — an empty allowlist means an empty
			// allowlist, and no header value changes that.
			name:  "no hop is trusted, so the header is not read at all",
			xff:   "198.51.100.4, 192.0.2.7",
			trust: nil,
			want:  testPeerAddr,
		},
		{
			// An allowlist that covers the whole chain, AND the peer, leaves
			// nothing untrusted to take. Falling back to the peer is the
			// strictest reading and the only one that cannot be argued into
			// believing a client-written entry; pinning it stops a later resolver
			// "improving" this into returning the leftmost.
			//
			// The peer has to be on this list too: without it lever never reaches
			// the walk at all, and the case would be asserting the untrusted path
			// under a trusted-sounding name.
			name: "every hop and the peer itself are trusted",
			xff:  "198.51.100.4, 192.0.2.7",
			trust: []netip.Prefix{
				netip.MustParsePrefix("198.51.100.0/24"),
				netip.MustParsePrefix("192.0.2.7/32"),
				netip.MustParsePrefix(testPeerOnly + "/32"),
			},
			want: testPeerAddr,
		},
	}

	for _, tc := range table {
		t.Run(tc.name, func(t *testing.T) {
			got := resolvedWith(t, tc.trust, map[string]string{"X-Forwarded-For": tc.xff})
			if got != tc.want {
				t.Errorf("X-Forwarded-For %q under %v resolved to %q, want %q", tc.xff, tc.trust, got, tc.want)
			}
		})
	}
}

func TestClientIPWalksPastTheTrustedPeerToTheClient(t *testing.T) {
	// The peer being trusted is what OPENS the walk; the peer itself is never the
	// answer while the chain has an untrusted entry in it. The allowlist here is
	// the peer ALONE, so the rightmost entry is untrusted and the walk stops
	// there — which is the client.
	//
	// The chain is written so the TRUSTED hop is the one nearest the peer and the
	// client sits further left, which is the shape a real chain has: each hop
	// appends what it connected from, so the entry a proxy writes is the one
	// naming the hop in front of it.
	got := resolvedWith(t, []netip.Prefix{netip.MustParsePrefix(testPeerOnly + "/32")},
		map[string]string{"X-Forwarded-For": "198.51.100.4, 192.0.2.7"})
	if got, want := got, "192.0.2.7"; got != want {
		t.Errorf("client address = %q, want %q: the walk did not start at the right of the list", got, want)
	}
}

func TestClientIPSkipsTrustedHopsAndStopsAtTheClient(t *testing.T) {
	// The same chain with BOTH hops trusted, which is the case that actually
	// exercises the skip: the walk steps over 192.0.2.7 because it is a trusted
	// proxy, then over 192.0.2.9, and lands on the client. A resolver that took
	// the leftmost would land in the same place by luck; one that took the
	// rightmost trusted entry, or that stopped at the first hop it recognised,
	// would not.
	got := resolvedWith(t, trustedProxyPrefixes(),
		map[string]string{"X-Forwarded-For": "198.51.100.4, 192.0.2.9, 192.0.2.7"})
	if got, want := got, "198.51.100.4"; got != want {
		t.Errorf("client address = %q, want %q: the walk stopped at a trusted hop", got, want)
	}
}

func TestClientIPIgnoresTheOtherHeadersOnceThePeerIsTrusted(t *testing.T) {
	// Being a trusted peer opens X-Forwarded-For and nothing else. X-Real-IP and
	// True-Client-IP each name ONE address rather than a chain, so there is no
	// right-to-left walk to apply to them: a trusted proxy's own X-Real-IP is
	// indistinguishable from a client that set one, which is why no authority
	// consulted treats either as trustworthy evidence.
	//
	// X-Forwarded-For is present too and is where the walk lands, so this test
	// also pins the precedence: the chain wins over the two single-address
	// headers sitting beside it.
	trusted := []netip.Prefix{netip.MustParsePrefix(testPeerOnly + "/32")}
	headers := map[string]string{
		"X-Forwarded-For": "198.51.100.4, 192.0.2.7",
		"X-Real-IP":       "203.0.113.9",
		"True-Client-IP":  "203.0.113.8",
	}

	got := resolvedWith(t, trusted, headers)
	if got, want := got, "192.0.2.7"; got != want {
		t.Errorf("client address = %q, want the X-Forwarded-For walk's %q: X-Real-IP or True-Client-IP was believed",
			got, want)
	}
	if got == "203.0.113.9" || got == "203.0.113.8" {
		t.Errorf("client address %q came from a single-address header", got)
	}
}

func TestClientIPIgnoresAMalformedXFFHopAndKeepsWalking(t *testing.T) {
	// An unparseable hop is a hop that cannot be classified, not a chain that
	// ends. Stopping there would hand the answer to whoever wrote the garbage: an
	// attacker appends to the LEFT of the trusted hops, so a resolver that
	// aborted on the first entry it could not parse would be steered by exactly
	// the entry an attacker controls. Skipping keeps the walk's own rule — first
	// hop that is not provably a trusted peer — intact.
	//
	// trustedProxyPrefixes covers the peer httptest arrives from, so the walk is
	// reached in every case below rather than short-circuited to the peer.
	trusted := trustedProxyPrefixes()
	table := []struct {
		name string
		xff  string
		want string
	}{
		{
			name: "a malformed entry left of the answer",
			xff:  "not-an-ip, 198.51.100.4, 192.0.2.7",
			want: "198.51.100.4",
		},
		{
			name: "a bracketed IPv6 entry left of the answer",
			xff:  "[2001:db8::1]:8080, 198.51.100.4, 192.0.2.7",
			want: "198.51.100.4",
		},
		{
			// The only case whose answer is the peer: every entry is
			// unclassifiable, so nothing in the chain can be adopted.
			name: "no entry is parseable at all",
			xff:  "nonsense, also-nonsense",
			want: testPeerAddr,
		},
	}

	for _, tc := range table {
		t.Run(tc.name, func(t *testing.T) {
			got := resolvedWith(t, trusted, map[string]string{"X-Forwarded-For": tc.xff})
			if got != tc.want {
				t.Errorf("X-Forwarded-For %q resolved to %q, want %q", tc.xff, got, tc.want)
			}
		})
	}
}

func TestClientIPDropsAnEmptyXFFHop(t *testing.T) {
	// " , 198.51.100.4, 192.0.2.7, , " — a proxy that wrote empty elements. An
	// empty string is not an address and must not become the answer, or the log
	// field and the budget key would go blank for a request that had a perfectly
	// good client address.
	got := resolvedWith(t, trustedProxyPrefixes(), map[string]string{
		"X-Forwarded-For": " , 198.51.100.4, 192.0.2.7, , ",
	})
	if got, want := got, "198.51.100.4"; got != want {
		t.Errorf("client address = %q, want %q: an empty X-Forwarded-For element was taken as an address", got, want)
	}
}

func TestClientIPIgnoresAnEmptyXForwardedForHeader(t *testing.T) {
	// A header that is present and empty. Nothing to walk, so the peer stands —
	// and the answer is still non-empty, which the claim-rejection log assertion
	// in handlers_pairing_log_test.go depends on.
	got := resolvedWith(t, trustedProxyPrefixes(), map[string]string{"X-Forwarded-For": ""})
	if got != testPeerAddr {
		t.Errorf("an empty X-Forwarded-For resolved to %q, want the peer %q", got, testPeerAddr)
	}
}

func TestClientIPNeverYieldsAnEmptyAddress(t *testing.T) {
	// The fallback's floor. A handler reading the context must always get
	// something it can log and something a budget can key on, including the
	// degenerate request where there is no peer at all.
	//
	// A blank r.RemoteAddr cannot arrive through net/http — Serve refuses such a
	// request before any handler runs — so this drives the one layer that CAN be
	// reached with it, the pure walk, rather than pretending the middleware can.
	// What it pins is the property that matters: no entry of any shape, however
	// malformed, is ever returned as an address.
	table := []struct {
		name   string
		header []string
	}{
		{"every element empty", []string{", , ,"}},
		{"the header absent entirely", nil},
		{"a single whitespace element", []string{"   "}},
		{"only unparseable entries", []string{"nonsense, also-nonsense, -"}},
		{"an unterminated bracketed IPv6 entry", []string{"[2001:db8::1"}},
	}

	for _, tc := range table {
		t.Run(tc.name, func(t *testing.T) {
			resolved := rightmostUntrusted(tc.header, trustedProxyPrefixes())
			if resolved == "" {
				// "" is the walk signalling "fall back to the peer", which is
				// r.RemoteAddr and never blank.
				return
			}
			t.Errorf("the walk returned %q for %q, and a blank entry taken as an address "+
				"would blank the log field and the budget key for a request that had a good one",
				resolved, tc.header)
		})
	}

	// And the middleware end to end: the value it attaches is never blank, which
	// for a request with no peer at all means the zero value of r.RemoteAddr is
	// itself the answer. That is a property of the request net/http guarantees
	// rather than something this resolver can improve on — a hand-built request
	// with no peer has no address to report — and it is stated here so the
	// guarantee is not mistaken for one lever makes.
	req := &http.Request{Header: http.Header{}, RemoteAddr: httptest.DefaultRemoteAddr}
	var seen context.Context
	resolveClientIP(trustedProxyPrefixes())(http.HandlerFunc(
		func(_ http.ResponseWriter, r *http.Request) { seen = r.Context() },
	)).ServeHTTP(httptest.NewRecorder(), req)

	if seen == nil {
		t.Fatal("the handler never ran, so there is nothing to assert about the empty-address floor")
	}
	if got := ClientIPFrom(seen); got == "" {
		t.Error("the resolved client address is empty for a request whose only peer is " +
			"httptest.DefaultRemoteAddr, so the remote log field and the budget key would be blank")
	}
}

func TestClientIPFromIsEmptyOnAContextTheResolverNeverSaw(t *testing.T) {
	// The accessor's other half, and the reason it takes a context.Context rather
	// than an *http.Request: a test that calls a handler directly gets no
	// middleware and no address, and the accessor says so with the empty string
	// instead of inventing one. Same contract as RequestIDFrom.
	if got := ClientIPFrom(context.Background()); got != "" {
		t.Errorf("ClientIPFrom with no resolver in the ctx = %q, want the empty string", got)
	}
}

func TestClientIPDoesNotMutateRemoteAddr(t *testing.T) {
	// THE STRUCTURAL DIFFERENCE FROM chimw.RealIP, which rewrote r.RemoteAddr in
	// place. A value an attacker can rename by sending a header stopped being the
	// value every downstream reader trusted, but it stayed the value the request
	// object itself carried into anything that read it later. This resolver's
	// answer travels on the context, so r.RemoteAddr remains the fact about the
	// connection.
	//
	// Asserted against the SAME request object the handler sees, which is what a
	// middleware that rebuilt the request would get wrong.
	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("X-Forwarded-For", "203.0.113.9")
	before := req.RemoteAddr

	var seenInHandler string
	resolveClientIP(trustedProxyPrefixes())(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seenInHandler = r.RemoteAddr
	})).ServeHTTP(httptest.NewRecorder(), req)

	if seenInHandler != before {
		t.Errorf("RemoteAddr changed from %q to %q: the resolver mutates the request, not just the context",
			before, seenInHandler)
	}
	if req.RemoteAddr != before {
		t.Errorf("RemoteAddr on the caller's request changed from %q to %q", before, req.RemoteAddr)
	}
}

func TestClientIPNeverPanicsOnAnAllowlistItCannotMatch(t *testing.T) {
	// lever's boot contract forbids a panic outside main, and a resolver that
	// indexed into a parsed address would violate it the first time an IPv6
	// allowlist met an IPv4 peer. Every combination here has to ANSWER rather
	// than crash, and the answer for an unmatchable hop is the walk's own rule.
	//
	// The malformed-CIDR half of the construction contract is config's, and is
	// pinned in internal/config: TestLoadTrustedProxiesRejectsWhatItCannotParse
	// refuses LEVER_TRUSTED_PROXIES at load. A hand-built Config is the only
	// route by which a prefix the resolver dislikes could arrive, and this is the
	// assertion for what it does then.
	cases := []struct {
		name    string
		trust   []netip.Prefix
		headers map[string]string
		want    string
	}{
		{
			// The peer is in the allowlist's family, so the walk runs, and the
			// IPv4 hops are classified against an IPv6 range: every one is a
			// plain "not contained", which is a no rather than a panic.
			name:    "an IPv6 allowlist against an IPv4 chain",
			trust:   []netip.Prefix{netip.MustParsePrefix("2001:db8::/32"), netip.MustParsePrefix(testPeerOnly + "/32")},
			headers: map[string]string{"X-Forwarded-For": "198.51.100.4, 192.0.2.7"},
			want:    "192.0.2.7",
		},
		{
			name:    "an IPv4 allowlist against an IPv6 chain",
			trust:   []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24"), netip.MustParsePrefix(testPeerOnly + "/32")},
			headers: map[string]string{"X-Forwarded-For": "2001:db8::4, 2001:db8::7"},
			want:    "2001:db8::7",
		},
		{
			// An allowlist holding neither family: nothing matches, so nothing in
			// the chain is believed and the peer stands.
			name:    "an allowlist of neither family",
			trust:   []netip.Prefix{netip.MustParsePrefix("2001:db8::/32")},
			headers: map[string]string{"X-Forwarded-For": "198.51.100.4, 198.51.100.5"},
			want:    testPeerAddr,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got := resolvedWith(t, tc.trust, tc.headers)
			if got != tc.want {
				t.Errorf("client address = %q, want %q", got, tc.want)
			}
		})
	}
}

func TestClientIPTrustedProxiesAreCopiedNotAliased(t *testing.T) {
	// The allowlist comes from a Config the process holds for its lifetime and the
	// middleware outlives every request, so a caller mutating the slice afterwards
	// must not change what a running lever believes. Without the copy, widening
	// the list in place would silently make every client a trusted proxy.
	//
	// The mutation has to land on an entry the walk actually CONSULTS, or the
	// aliasing goes unnoticed: the widened /0 is matched against the RIGHTMOST XFF
	// entry — the first one the walk examines — and under an alias that entry
	// would be classified as a trusted hop and skipped, moving the answer one hop
	// further left.
	trusted := []netip.Prefix{
		netip.MustParsePrefix("10.1.2.3/32"),
		netip.MustParsePrefix(testPeerOnly + "/32"),
	}
	mw := resolveClientIP(trusted)

	trusted[0] = netip.MustParsePrefix("0.0.0.0/0")

	got := resolvedThrough(t, mw, map[string]string{"X-Forwarded-For": "198.51.100.4, 10.1.2.3"})
	if got, want := got, "198.51.100.4"; got != want {
		t.Errorf("client address = %q after the caller widened the allowlist, want %q: "+
			"the middleware aliased the caller's slice, so 10.1.2.3 became a trusted hop and the walk stepped over it",
			got, want)
	}
}

func TestClientIPResolvesThroughTheRealChain(t *testing.T) {
	// The wiring assertion: the resolver is IN buildMiddlewareChain, not merely
	// defined beside it, so a handler reached through the chain sees the resolved
	// address on its context. Without this, every test above could pass against a
	// resolver nothing ever mounted.
	logger, _ := newTestLogger()
	mw := buildMiddlewareChain(logger, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")})

	req := httptest.NewRequest(http.MethodGet, "/healthz", nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.4, 192.0.2.7")

	var seen string
	mw(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		seen = ClientIPFrom(r.Context())
	})).ServeHTTP(httptest.NewRecorder(), req)

	if got, want := seen, "198.51.100.4"; got != want {
		t.Errorf("client address through buildMiddlewareChain = %q, want %q", got, want)
	}
}
