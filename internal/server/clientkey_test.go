// The /64 canonicalisation the two address-keyed budgets are keyed through: the
// eight properties CanonicaliseClientAddress owes a caller, and nothing about
// which ADDRESS the resolver returns.
//
// It is clientkey.go's mirror (AGENTS.md — "tests mirror their production file").
// The split of subjects is the one clientip_test.go's header already draws: this
// file owns the KEY form, clientip_test.go owns the RESOLVER, and the two
// consumers — the claim budget's Allow call and the login budget's — have a pin of
// their own each.
//
// THE LOAD-BEARING DIRECTION IN THIS FILE IS THE NEGATIVE. Every masking rule is
// easy to write and trivially over-applied, and an over-application is not a
// cosmetic bug: masking a v4-mapped address collapses it to ::/64, so every such
// client would share ONE bucket with every other, and re-rendering an IPv4 key
// would move every existing pin, every saved log query and every bucket at once.
// Four of the eight cases below exist to stop that, and TestClaimBudgetKeysOneBucketPerIPv6Slash64
// is the consumer-side version.
package server

import (
	"net"
	"net/netip"
	"testing"
)

// TestCanonicaliseCollapsesAnIPv6Slash64ToOneKey is the fix in one line: two
// addresses a single host can mint, inside one /64, canonicalise to the SAME
// string.
//
// These are not two hypothetical clients. An SLAAC host mints a temporary privacy
// address per destination and a new one every 24 hours or so, all inside the /64
// its router advertised, so a key taken from the full address lets one host win a
// fresh budget per request — which is the whole of the gap LEVER_CLAIM_BURST and
// LEVER_CLAIM_INTERVAL were meant to close.
//
// The expected value is written out rather than derived with
// CanonicaliseClientAddress, so the test cannot pass by agreeing with itself.
func TestCanonicaliseCollapsesAnIPv6Slash64ToOneKey(t *testing.T) {
	const want = "2001:db8:1:2::"

	for _, addr := range []string{"2001:db8:1:2:3:4:5:6", "2001:db8:1:2:a:b:c:d"} {
		if got := CanonicaliseClientAddress(addr); got != want {
			t.Errorf("CanonicaliseClientAddress(%q) = %q, want %q: two addresses inside one "+
				"/64 must key the same bucket", addr, got, want)
		}
	}
}

// TestCanonicaliseKeepsDifferentIPv6Slash64sApart is the other half of the same
// coin: collapsing within a /64 must not collapse everything.
//
// A canonicaliser that returned a constant would pass the test above and hand
// every IPv6 client on the internet one shared budget, which is a denial of
// service aimed at legitimate users rather than a limit on one of them.
func TestCanonicaliseKeepsDifferentIPv6Slash64sApart(t *testing.T) {
	const (
		first  = "2001:db8:1:2:3:4:5:6"
		second = "2001:db8:1:3::1"
	)

	gotFirst := CanonicaliseClientAddress(first)
	gotSecond := CanonicaliseClientAddress(second)

	if gotFirst == gotSecond {
		t.Errorf("%q and %q canonicalise to the same key %q: they are in different /64s, "+
			"so collapsing them puts two unrelated hosts in one budget", first, second, gotFirst)
	}
	// Both must still be masked forms, or the two keys could differ only by
	// carrying the hosts' own bits and the test above would be about spelling.
	if gotFirst != "2001:db8:1:2::" || gotSecond != "2001:db8:1:3::" {
		t.Errorf("canonicalised keys = (%q, %q), want (%q, %q)",
			gotFirst, gotSecond, "2001:db8:1:2::", "2001:db8:1:3::")
	}
}

// TestCanonicaliseMasksAnIPv6AddressCarryingAPort pins the shape the resolver's
// FALLBACK path produces, which is the case an implementation that forgets
// net.SplitHostPort gets wrong.
//
// It is also the DEFAULT: with no LEVER_TRUSTED_PROXIES set the resolved address
// is r.RemoteAddr verbatim, port included (clientip.go's doc comment argues that
// keeping the port is policy, and it is — for a budget keyed on IPv4). A
// canonicaliser that assumed a bare address would parse "[2001:db8::1]:443" as
// nothing at all and return it unchanged, so the budget would go on missing the
// same rotation for exactly the clients that never configure a proxy.
func TestCanonicaliseMasksAnIPv6AddressCarryingAPort(t *testing.T) {
	const want = "2001:db8::"

	withPort := CanonicaliseClientAddress("[2001:db8::1]:443")
	if withPort != want {
		t.Errorf("CanonicaliseClientAddress(\"[2001:db8::1]:443\") = %q, want %q: the port has to "+
			"come off before the address is parsed, or no masking happens", withPort, want)
	}
	if bare := CanonicaliseClientAddress("2001:db8::1"); bare != withPort {
		t.Errorf("the ported form = %q and the bare form = %q, want them identical: the two are the "+
			"same client and must key the same bucket", withPort, bare)
	}
}

// TestCanonicaliseNormalisesIPv6HexCase pins that hex case is not part of the key.
//
// It falls out of netip.Addr.String() rather than being implemented here, and it
// is worth pinning because the value is a MAP KEY: two spellings of one address
// that canonicalised differently would hand one host two budgets.
func TestCanonicaliseNormalisesIPv6HexCase(t *testing.T) {
	upper := CanonicaliseClientAddress("2001:DB8:1::1")
	lower := CanonicaliseClientAddress("2001:db8:1::1")

	if upper != lower {
		t.Errorf("the upper-case spelling = %q and the lower-case one = %q, want them identical",
			upper, lower)
	}
	if want := "2001:db8:1::"; upper != want {
		t.Errorf("2001:DB8:1::1 canonicalised to %q, want %q", upper, want)
	}
}

// TestCanonicaliseMasksTheIPv6Loopback pins ::1, the shape a loopback IPv6 client
// produces: localhost, and a health probe or a smoke test run on the box.
//
// It masks to ::/64 rather than to ::1 itself, and that is the rule applied
// without exception rather than a special case — a canonicaliser with an
// exception for the loopback would be a canonicaliser two rules wide, and the
// second one is the one an operator never sees tested.
func TestCanonicaliseMasksTheIPv6Loopback(t *testing.T) {
	if got, want := CanonicaliseClientAddress("::1"), "::"; got != want {
		t.Errorf("CanonicaliseClientAddress(\"::1\") = %q, want %q", got, want)
	}
}

// TestCanonicaliseLeavesIPv4ByteForByteAlone is the pin that stops the next reader
// "fixing" the asymmetry, and the most important negative in the file.
//
// Three reasons the IPv4 arm is the input string and not a re-rendering of it:
//
//  1. IPv4 has no analogue of the SLAAC rotation problem — no host mints a fresh
//     address per request — so there is nothing for a mask to catch.
//  2. The resolver deliberately KEEPS the TCP source port on its fallback address,
//     and stripping it here would quietly undo that policy for every IPv4 client.
//  3. Addr.String() normalises, so re-rendering would rewrite the "remote" value
//     an existing budget key carries — 2001:DB8::1 would move bucket, and an IPv4
//     address carrying a leading zero in an octet would move key — for a purely
//     cosmetic gain.
//
// The expectation is the input, port and all, asserted as a literal.
func TestCanonicaliseLeavesIPv4ByteForByteAlone(t *testing.T) {
	for _, addr := range []string{"192.0.2.1:1234", "192.0.2.1", "0.0.0.0:0", testPeerAddr} {
		if got := CanonicaliseClientAddress(addr); got != addr {
			t.Errorf("CanonicaliseClientAddress(%q) = %q, want it unchanged: IPv4 is not masked and "+
				"not re-rendered, port included", addr, got)
		}
	}
}

// TestCanonicaliseLeavesV4MappedIPv6Alone pins the exclusion that keeps the change
// from being a catastrophe: masking a v4-mapped address to /64 yields ::/64, so
// every such client would share ONE bucket with every other one on the internet.
//
// Verified against net/netip rather than assumed:
// netip.MustParseAddr("::ffff:192.0.2.1").Prefix(64).Masked() is ::/64, and
// netip.Addr.String() renders ::ffff:192.0.2.1 back as "::ffff:192.0.2.1". The
// first is why Is4In6 has to be excluded, the second is why the untouched arm
// returns the input rather than a re-rendering of it.
func TestCanonicaliseLeavesV4MappedIPv6Alone(t *testing.T) {
	const v4Mapped = "::ffff:192.0.2.1"

	if got := CanonicaliseClientAddress(v4Mapped); got != v4Mapped {
		t.Errorf("CanonicaliseClientAddress(%q) = %q, want it unchanged: a /64 mask on a v4-mapped "+
			"address collapses to ::/64, which would put every such client in one bucket", v4Mapped, got)
	}
	// The ported shape too, because it arrives the same way a real r.RemoteAddr
	// does and the ported parse must not take a different branch.
	const v4MappedPorted = "[::ffff:192.0.2.1]:54321"
	if got := CanonicaliseClientAddress(v4MappedPorted); got != v4MappedPorted {
		t.Errorf("CanonicaliseClientAddress(%q) = %q, want it unchanged", v4MappedPorted, got)
	}
}

// TestCanonicaliseReturnsWhatItCannotParseUnchanged pins the fail-safe direction:
// an address that will not parse keeps the exact string it arrived with, and
// nothing in the function can panic on one.
//
// The direction is the resolver's own. resolveClientIP's contract is that the
// answer is never a panic and the field is never rewritten into something worse,
// and a budget key is the same kind of value: an operator reading "not-an-address"
// in a log line learns something true, where an operator reading "" learns only
// that the canonicaliser ran. It is also why ClientIPFrom("") staying "" keeps
// meaning what it says: the login budget's own empty-address fallback runs before
// this function ever sees the value.
//
// THE TABLE BELOW IS UNPARSEABLE ADDRESSES ONLY, AND "2001:db8::1%eth0" IS NOT ONE
// OF THEM. It parses — netip.ParseAddr succeeds and keeps the zone — so it belongs
// to the OTHER untouched arm, TestCanonicaliseReturnsAZonedAddressUnchanged, and
// leaving it here conflated the two: this table would have passed with the zone arm
// of CanonicaliseClientAddress deleted, because the parse guard above catches the
// value either way. A zoned address in the unparseable table was the only reason
// the zone arm had no test naming it.
func TestCanonicaliseReturnsWhatItCannotParseUnchanged(t *testing.T) {
	for _, addr := range []string{"", "not-an-address", "192.0.2", "[::1]", ":::1"} {
		func() {
			defer func() {
				if r := recover(); r != nil {
					t.Errorf("CanonicaliseClientAddress(%q) panicked with %v, want the input back", addr, r)
				}
			}()
			if got := CanonicaliseClientAddress(addr); got != addr {
				t.Errorf("CanonicaliseClientAddress(%q) = %q, want it unchanged", addr, got)
			}
		}()
	}
}

// TestCanonicaliseReturnsAZonedAddressUnchanged pins the arm an 18-line comment
// in clientkey.go is written for, and until now no test named.
//
// It is the arm the parse guard CANNOT cover, which is the whole reason it exists
// as a separate arm: "2001:db8::1%eth0" PARSES. netip.ParseAddr keeps the zone, so
// a zoned address falls through the guard above and reaches the mask, and the mask
// would drop the zone without telling anybody.
//
// WHY DROPPING IT IS THE WRONG DIRECTION. A zone names a local interface, not a
// route: %eth0 on one host and %eth0 on the next are different physical ports, so
// two hosts presenting the same zone from the same /64 are not thereby the same
// host and must not share a bucket. Merging their keys would hand a budget to
// whoever chose to present a zone, which is the opposite of a bound.
//
// Both forms come back BYTE-IDENTICAL — the input string, zone and all, with the
// port still on the second one — and that is the property: the key is at worst as
// specific as the input and never coarser than the canonicaliser was asked to make
// it. The expectation is written as a literal, so the test cannot pass by agreeing
// with the function.
func TestCanonicaliseReturnsAZonedAddressUnchanged(t *testing.T) {
	for _, addr := range []string{"2001:db8::1%eth0", "[2001:db8::1%eth0]:443", "fe80::1%lo"} {
		// The premise, asserted rather than assumed: if any of these stopped
		// parsing, the test would still pass while proving nothing about the zone
		// arm — it would be asserting the parse guard's behaviour twice.
		if host, _, splitErr := net.SplitHostPort(addr); splitErr == nil {
			if _, err := netip.ParseAddr(host); err != nil {
				t.Fatalf("the premise is gone: the host part of %q (%q) is not a parseable "+
					"address, so it belongs in TestCanonicaliseReturnsWhatItCannotParseUnchanged "+
					"and not here: %v", addr, host, err)
			}
		} else if _, err := netip.ParseAddr(addr); err != nil {
			t.Fatalf("the premise is gone: %q is not a parseable address, so it belongs in "+
				"TestCanonicaliseReturnsWhatItCannotParseUnchanged and not here: %v", addr, err)
		}
		if got := CanonicaliseClientAddress(addr); got != addr {
			t.Errorf("CanonicaliseClientAddress(%q) = %q, want it byte-identical: a zone names a "+
				"local interface rather than a route, so masking it would merge two hosts that "+
				"are not the same host", got, addr)
		}
	}
}
