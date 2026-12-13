// Package server — the address-keyed budget's form, which is not the resolver's form.
//
// The FORM an address-keyed budget keys on, which is not the form the resolver
// returns.
//
// WHY THIS IS A FILE OF ITS OWN AND NOT A LINE IN clientip.go. The two answer
// different questions. clientip.go answers "which address did this request come
// from", and its answer is a FACT about the connection: the request logger writes
// it, the claim-rejected audit record writes it, and a test at either end pins
// them. This file answers "which bucket does that address spend from", and its
// answer is a KEY: nothing about it is a claim on the connection, and it is
// allowed to be coarser than the truth.
//
// Keeping them apart is why the canonicalisation happens in the CONSUMERS rather
// than inside resolveClientIP. A resolver that rewrote its answer would rewrite
// the log field too, and the log field is the one an operator searches by.
package server

import (
	"net"
	"net/netip"
)

// ipv6BudgetPrefixLen is the SLAAC unit a budget is bounded by, in bits.
//
// A named constant rather than a 64 at the one call site below, because the number
// carries the whole argument in CanonicaliseClientAddress's doc comment and a bare
// 64 reads as arbitrary where this does not.
const ipv6BudgetPrefixLen = 64

// CanonicaliseClientAddress returns the form of addr a rate-limit budget keys on:
// an IPv6 address masked to its /64, and everything else unchanged.
//
// WHY /64 AND NOT SOMETHING TIGHTER. An IPv6 host is assigned a /64 by SLAAC and
// mints an unbounded number of addresses inside it — a privacy temporary address
// per destination, and a new one every 24 hours or so. Keying on the full address
// therefore lets one host win a fresh budget per request, which is the whole of
// the gap: LEVER_CLAIM_BURST and LEVER_CLAIM_INTERVAL never engage for such a
// client at all. The /64 is the smallest unit that contains every address one host
// can present, so it is the tightest bound SLAAC cannot rotate out of.
// go-chi/httprate's CanonicalizeIP makes the same choice.
//
// IPv4 IS NOT TOUCHED, and that is a decision rather than an omission. The
// resolver deliberately keeps the TCP source port on its fallback address (see
// resolveClientIP's doc comment: stripping it would collapse every client behind
// one NAT onto a single bucket, "a stricter bound on legitimate users than anybody
// asked for and a looser one on nobody"). IPv4 has no analogue of the SLAAC
// rotation problem, so masking it would only make the bound stricter for no gain.
//
// V4-MAPPED IPv6 IS NOT TOUCHED EITHER, and there the reason is arithmetic rather
// than policy: netip.MustParseAddr("::ffff:192.0.2.1").Prefix(64).Masked() is
// ::/64, so masking it would put every such client in ONE bucket with every other
// one — a denial of service aimed at legitimate users rather than a limit on one
// of them. Addr.Is4In6 is the exclusion, and Addr.Prefix's z4 case shows why the
// alternative would be worse: a v4-mapped Addr carries the 96-bit ::ffff:0:0
// offset, so a 64-bit mask of it is not "the low 64 bits of the IPv4 address".
//
// An address that does not parse is returned UNCHANGED. The resolver's contract is
// that the answer is never a panic and the field is never rewritten into something
// worse, so a value that will not parse keeps the exact string it arrived with —
// the same fail-safe direction peerTrusted takes.
//
// AN ADDRESS CARRYING A ZONE IS RETURNED UNCHANGED TOO, and the fail-safe has to
// say so explicitly because it does not fall out of the rule above: an address
// with a zone PARSES. netip.ParseAddr("2001:db8::1%eth0") succeeds and keeps the
// zone, so a zoned address reaches the mask below unless something turns it away,
// and the mask would drop the zone without telling anybody. A zone names a local
// interface rather than a route, so "%eth0" on one host and "%eth0" on the next
// are different physical ports and not one client; merging them would hand a
// budget to whoever chose to present a zone, which is the opposite of a bound.
// Keying on what arrived is at worst as specific as the input and never coarser
// than the canonicaliser was asked to make it.
//
// WHAT IT MUST NOT BE USED FOR: the request log's "remote" field and the
// claim-rejected audit record's "remote" field. Both keep carrying
// ClientIPFrom's answer verbatim, because they carry a fact about the connection
// and this function's answer is a coarser one chosen for bucket arithmetic. Do not
// "unify" them: an operator searching a log for an address wants the address the
// request arrived from, and rewriting that field to a masked /64 would also break
// every saved query an operator has against the log.
// A consumer that keeps the two in one variable is how the rule gets broken by
// accident, so both budgets now name them separately — `key` for the Allow call,
// `resolved` for the record — and the two happen to be the same string for an
// IPv4 client and no such thing as it.
func CanonicaliseClientAddress(addr string) string {
	// The port comes off when there is one, exactly as resolveClientIP does it:
	// the error is ignored and the whole string is used in its place, because an
	// address with no port is legal from an X-Forwarded-For entry. The port matters
	// here more than anywhere else, because the resolver's DEFAULT answer — no
	// trusted proxy configured — is r.RemoteAddr verbatim, port included, so an
	// implementation that assumed a bare address would mask nothing for exactly
	// the clients that never set LEVER_TRUSTED_PROXIES.
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}

	ip, err := netip.ParseAddr(host)
	if err != nil {
		// Unparseable or empty: the input stands. See the doc comment for why
		// returning it is the fail-safe direction.
		return addr
	}

	if ip.Zone() != "" {
		// Zoned, so returned UNCHANGED. The parse guard above cannot catch this
		// case: netip.ParseAddr("2001:db8::1%eth0") SUCCEEDS and keeps the zone —
		// ParseAddr's own success path returns AddrFrom16(ip).WithZone(zone), so
		// the zone is carried through rather than stripped — which means without
		// this arm a zoned address falls through to the mask below and its zone is
		// silently dropped on the way.
		//
		// The stdlib is cited by symbol, not by line, for the reason
		// deleteExpiredPairingCodesSQL gives for naming an index instead of citing
		// a migration line: a line number is a fact about a file that moves, and
		// netip.go's success path is not on a stable line across Go releases.
		//
		// WHY DROPPING IT IS THE WRONG DIRECTION. A zone names a local interface,
		// not a route: %eth0 on one host and %eth0 on the next identify different
		// physical ports, so two hosts presenting "%eth0" from the same /64 are
		// NOT thereby the same host and must not share a bucket. Masking would
		// merge those keys, which is a budget handed to an attacker rather than a
		// bound on one. Keying on exactly what arrived is the conservative
		// direction: the key is then at worst as specific as the input, never
		// coarser than the canonicaliser was asked to make it.
		//
		// It is also the fail-safe the doc comment already promises, extended to
		// the case that parses but still should not be rewritten.
		return addr
	}

	if !ip.Is6() || ip.Is4In6() {
		// IPv4 and v4-mapped IPv6 both return the INPUT rather than a
		// re-rendered form. Addr.String() normalises — 2001:DB8::1 comes back
		// "2001:db8::1" — so re-rendering would rewrite the key and the log value
		// for a purely cosmetic gain, and move every existing pin with it.
		return addr
	}

	// Prefix(64) on a 128-bit address cannot fail: the error is for b > BitLen,
	// and 64 is below 128. Checked rather than asserted on, because AGENTS.md
	// forbids a panic outside main and this function runs on the request path.
	prefix, err := ip.Prefix(ipv6BudgetPrefixLen)
	if err != nil {
		return addr
	}

	// .Addr() and not String(), and that one call is the whole of the /64 key's
	// correctness. Verified against $(go env GOROOT)/src/net/netip/netip.go
	// rather than assumed: Addr.Prefix returns a netip.Prefix (line 679), so
	// .Masked() is a Prefix.Masked() (line 1407) and the .String() at the end of
	// this expression was Prefix.String (line 1580), which renders CIDR notation
	// — "2001:db8:1:2::/64". Addr.String (line 787) dispatches to appendTo6, and
	// appendTo6 (line 899) never emits a '/'; the only suffix it appends is the
	// zone. There is no bit-length carry-over to strip either: PrefixFrom copies
	// the Addr as-is and records the width separately in bitsPlusOne, so
	// prefix.Masked().Addr().BitLen() is 128 and nothing dangles off it.
	//
	// Dropping the suffix is the point, not a tidiness. This value is a MAP KEY:
	// it goes into the limiter as the bucket address and into a log line beside
	// the real one, and every other key the package hands the limiter is a bare
	// address. A key reading "2001:db8:1:2::/64" next to a request logged from
	// "2001:db8:1:2:3:4:5:6" is two spellings of one client, which is precisely
	// the failure the collapse this line produces exists to prevent.
	return prefix.Masked().Addr().String()
}
