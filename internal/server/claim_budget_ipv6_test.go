// The claim budget's IPv6 /64 keying: the bucket-address arm of clientkey.go,
// exercised through the router rather than by calling CanonicaliseClientAddress
// directly.
//
// It is the consumer-side half of clientkey_test.go, which pins the canonicaliser
// in isolation; this file pins that the claim budget actually keys on its answer.
// The split follows AGENTS.md's "tests mirror their production file" and its rule
// that a file about to cross the 600-line tripwire is split in the commit that
// grows it: claim_budget_test.go was already past that line, and this commit
// grows clientkey.go's documented behaviour, so the IPv6 bucket key — the newest
// subject in the package and the one with its own subject line — moved out here
// rather than being appended to the long file.
//
// postClaimFrom came across with its one test, because the helper exists only to
// serve that test: it is the only way to choose the TCP peer, and peer choice is
// the whole of what keying is under test. postClaim itself stayed behind,
// untouched — fifteen call sites in this package share its signature and none of
// them cares which peer arrived.
//
// Nothing crossed a package boundary, and no assertion changed: the expected keys
// below are the plain masked addresses the canonicaliser owes, "2001:db8:1:2::"
// and not its CIDR spelling.
package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/ratelimit"
)

// postClaimFrom is postClaim with the TCP peer chosen by the caller, which is the
// only way to reach the budget's KEYING rather than its rendering.
//
// It exists beside postClaim rather than as a fourth parameter of it because
// postClaim's signature is shared by fifteen call sites in this package and none
// of them cares which peer arrived: httptest.NewRequest's own 192.0.2.1:1234 is
// the peer every one of those tests means. A signature change would edit all
// fifteen to no purpose. This is postClaim's three lines plus one assignment, and
// the duplication is the cheaper of the two.
//
// The assignment is what makes the request's peer an IPv6 one, so the resolver's
// fallback path answers r.RemoteAddr verbatim and the claim budget canonicalises
// it. Nothing here configures a trusted proxy: the budget's key is the peer in
// every test that uses this.
func postClaimFrom(srv *Server, body, remote string) *httptest.ResponseRecorder {
	req := httptest.NewRequest(http.MethodPost, "/v1/pairing/claim", strings.NewReader(body))
	req.RemoteAddr = remote
	rec := httptest.NewRecorder()
	srv.Router().ServeHTTP(rec, req)
	return rec
}

// TestClaimBudgetKeysOneBucketPerIPv6Slash64 is the consumer-side half of
// clientkey_test.go's subject: the claim budget does not merely HAVE a
// canonicaliser, it keys on the canonical form.
//
// The gap it closes is one host with SLAAC privacy addresses. A host handed a /64
// mints a fresh address inside it per destination and every 24 hours or so, so a
// key taken from the full address gives that host a new budget on every request
// and LEVER_CLAIM_BURST never engages for it at all. Two peers inside one /64
// below are two addresses one such host would present within a minute of each
// other.
//
// The peers are written as net/http writes r.RemoteAddr: an IPv6 address in
// BRACKETS with its port. That is also what the resolver's fallback path hands
// the budget verbatim, port and all, with no trusted proxy configured — the
// default, and the case a canonicaliser that assumed a bare address would leave
// untouched.
//
// Every request is answered 201: the limiter is a double that allows, so what is
// under test is the KEY and not the bucket arithmetic, which is Task 1's.
func TestClaimBudgetKeysOneBucketPerIPv6Slash64(t *testing.T) {
	deps := testDeps()
	fake := &fakeLimiter{decision: ratelimit.Decision{Allowed: true}}
	deps.Limiter = fake
	srv, _, _ := newPairingServerWithDeps(t, nil, deps, testConfig())

	const (
		// Both inside 2001:db8:1:2::/64: the two a single SLAAC host would
		// present, one a privacy temporary address and one its next.
		firstPeer  = "[2001:db8:1:2:3:4:5:6]:5401"
		secondPeer = "[2001:db8:1:2:a:b:c:d]:5402"
		// A different /64, which must be a different host as far as the budget
		// is concerned.
		otherPeer = "[2001:db8:1:3::1]:5403"
	)

	for i, peer := range []string{firstPeer, secondPeer, otherPeer} {
		rec := postClaimFrom(srv, claimBody, peer)
		if rec.Code != http.StatusCreated {
			t.Fatalf("claim %d from %s = %d, want 201 (body %q)", i+1, peer, rec.Code, rec.Body.String())
		}
	}

	if len(fake.keys) != 3 {
		t.Fatalf("the limiter was asked %d times, want 3", len(fake.keys))
	}
	if fake.keys[0] != fake.keys[1] {
		t.Errorf("two addresses inside one /64 keyed %q and %q, want one bucket: an SLAAC host "+
			"mints a new address inside its /64 per request, so full-address keying lets one host "+
			"win a fresh budget every time", fake.keys[0], fake.keys[1])
	}
	if fake.keys[0] == fake.keys[2] {
		t.Errorf("2001:db8:1:2::/64 and 2001:db8:1:3::/64 both keyed %q, want two buckets: the "+
			"canonicalisation must not collapse unrelated hosts", fake.keys[0])
	}
	if got, want := fake.keys[0], "2001:db8:1:2::"; got != want {
		t.Errorf("the key for a /64 peer = %q, want %q: the port comes off and the host bits are "+
			"masked", got, want)
	}
	if got, want := fake.keys[2], "2001:db8:1:3::"; got != want {
		t.Errorf("the key for the other /64 = %q, want %q", got, want)
	}
}

// TestClaimBudgetRecordsTheResolvedAddressAndNotTheKey is the record-side half of
// clientkey.go's rule, and it exists because nothing else in the package asserted
// it. TestClaimBudgetKeysOneBucketPerIPv6Slash64 above allows every request, so it
// never reaches the audit record; the flood tests drive an IPv4 peer, where the
// key and the resolved address are the same string by accident and so a record
// carrying either one passes.
//
// This is the only place the two are asked to differ, and it is the family where
// they must: a rejecting limiter, an IPv6 peer, and the record read for its
// "remote" field. Both halves are asserted here because the whole point is that
// the two values are DIFFERENT and each ends up where it belongs — an assertion
// that checked only one of them would still pass if the other had collapsed onto
// it.
func TestClaimBudgetRecordsTheResolvedAddressAndNotTheKey(t *testing.T) {
	const (
		// net/http writes an IPv6 r.RemoteAddr in brackets with its port, and
		// with no trusted proxy configured that is what the resolver hands back
		// verbatim: port included.
		peer = "[2001:db8:1:2:3:4:5:6]:5401"
		// What CanonicaliseClientAddress owes for that peer: the host part with
		// the port off and the host bits masked. NO trailing "/64" — a bare
		// address, which is the form clientkey.go's doc requires of a map key.
		wantKey = "2001:db8:1:2::"
		// What the record owes: the resolved address, which for this peer is
		// exactly what arrived.
		wantRemote = peer
	)

	// A limiter that refuses every request, so the rejection path runs and the
	// record is written. A double rather than ratelimit.New because the budget's own
	// arithmetic is not what is under test: an exhausted real bucket would make this
	// test about internal/ratelimit as well.
	//
	// allowFor 0 with a decision whose Allowed is false is the "always refuse" shape
	// fakeLimiter documents for the renderer tests; refusedRetryAfter is left at its
	// zero so the Retry-After assertion stays out of this test's way.
	deps := testDeps()
	fake := &fakeLimiter{decision: ratelimit.Decision{}}
	deps.Limiter = fake
	srv, buf, _ := newPairingServerWithDeps(t, nil, deps, testConfig())

	rec := postClaimFrom(srv, claimBody, peer)
	if rec.Code != http.StatusTooManyRequests {
		t.Fatalf("an over-budget claim = %d, want 429 (body %q)", rec.Code, rec.Body.String())
	}
	if len(fake.keys) != 1 {
		t.Fatalf("the limiter was asked %d times, want 1", len(fake.keys))
	}

	// THE KEY HALF. The bucket was asked for the /64, and asked for it as a bare
	// address rather than in CIDR notation.
	if got := fake.keys[0]; got != wantKey {
		t.Errorf("the Allow key = %q, want %q: an IPv6 client's bucket is its /64, "+
			"so an SLAAC host cannot win a fresh budget by presenting a new address "+
			"inside it", got, wantKey)
	}
	if strings.HasSuffix(fake.keys[0], "/64") {
		t.Errorf("the Allow key %q is in CIDR notation, want the bare masked address: a "+
			"key reading \"2001:db8:1:2::/64\" beside a request logged from a full address is "+
			"two spellings of one client", fake.keys[0])
	}

	// THE RECORD HALF. The audit record names the RESOLVED address: the full peer
	// with its port, and not the /64 the bucket used.
	record := jsonRecordWith(t, buf.String(), "reason")
	got, _ := record["remote"].(string)
	if got != wantRemote {
		t.Errorf("the claim-rejected record's remote = %q, want %q: the record carries a fact "+
			"about the connection and the /64 is a bucket decision, so a masked value here "+
			"would also break every saved query an operator has against the log", got, wantRemote)
	}
	if strings.HasPrefix(got, wantKey) {
		t.Errorf("the record's remote = %q, which is the KEY %q: claimRejected is reading the "+
			"bucket's address instead of the resolved one, which is the collapse "+
			"CanonicaliseClientAddress's doc forbids", got, wantKey)
	}
	// The two really do differ for this peer, which is what makes the two
	// assertions above worth making together rather than one.
	if fake.keys[0] == got {
		t.Fatalf("the key %q and the record's remote %q are the same string for an IPv6 peer, "+
			"so this test is asserting one value twice and proves nothing about the split",
			fake.keys[0], got)
	}
}
