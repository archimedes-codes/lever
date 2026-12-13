// Package server — resolving which address a request came from, and putting it on the context.
//
// Resolving which address a request came from, and putting that answer on the
// request context.
//
// Split out of middleware.go rather than appended to it: this file's subject is
// the trust rule, which middleware.go does not own. What middleware.go owns is
// the ORDER the layers run in, and it now holds one line that calls into here.
//
// The rule, in one sentence: lever believes X-Forwarded-For only from a peer it
// has been told to believe, and then only for the part of the chain that peer
// appended.
package server

import (
	"context"
	"net"
	"net/http"
	"net/netip"
	"strings"
)

// xffHeader is the one proxy header lever reads, and the only one of the three a
// reverse proxy in front of it might write that is safe to read at all.
//
// X-Real-IP and True-Client-IP — the other two chimw.RealIP consulted — each name
// a single address rather than a chain, so there is no right-to-left walk to
// apply to them: a trusted proxy's own value is indistinguishable from a client's.
// They are not read here, and
// TestClientIPIgnoresTheOtherHeadersOnceThePeerIsTrusted pins that.
//
// It is a single-entry const rather than a group of three because only one of the
// three is ever read, and a group would imply the other two are handled somewhere
// in this file.
const xffHeader = "X-Forwarded-For"

// contextKeyClientIP keys the resolved client address in a request context. The
// type is unexported, so no other package can collide with it — the same shape
// contextKeyRequestID uses.
type contextKeyClientIP int

// contextKeyClientIPValue is the single key used for the client address.
const contextKeyClientIPValue contextKeyClientIP = iota

// ClientIPFrom returns the client address the resolver attached to ctx.
//
// It is the TCP peer when no trusted proxy is configured, which is the default
// and what CONTEXT.md's "client address" already describes: an address a client
// has not asserted for itself. With a trusted peer it is the rightmost
// X-Forwarded-For entry the walk did not classify as a trusted proxy — see
// resolveClientIP for the walk.
//
// The empty string means the resolver never ran: a handler called directly, as
// several tests in this package do, rather than through the router. A caller that
// logs or keys a budget should read that as an absent value, never as an address.
func ClientIPFrom(ctx context.Context) string {
	addr, _ := ctx.Value(contextKeyClientIPValue).(string)
	return addr
}

// resolveClientIP returns middleware that puts the resolved client address into
// the request context. It never mutates r.RemoteAddr.
//
// The rule it implements is the one nginx's set_real_ip_from plus
// real_ip_recursive, Caddy's trusted_proxies and Traefik's
// forwardedHeaders.trustedIPs all state, and the one chi v5.5.0's
// ClientIPFromXFF describes as mirroring "nginx, Apache, and Caddy":
//
//  1. A peer that is NOT in trusted gets no say. Every header is ignored and the
//     answer is the TCP peer, port included.
//  2. For a peer that IS, X-Forwarded-For is walked RIGHT TO LEFT: each entry is
//     skipped while it is a trusted proxy, and the first entry that is not one is
//     the client address.
//
// Right-to-left is the whole of the security. Each hop appends the address it
// connected from, so the entries nearest the right are the ones written by
// proxies lever was told to believe, and the leftmost entry is whatever the
// original client felt like sending. Trusting the leftmost — which is what
// chimw.RealIP does, with no trust check at all — therefore lets any caller
// rename itself, which is the impact GHSA-3fxj-6jh8-hvhx names as rate-limit
// evasion. There is no authority for "trust the leftmost" or "trust any peer"
// outside Traefik's escape hatch, which is labelled insecure for that reason.
// "Rightmost N trusted entries" is weaker still, because N is a guess about
// topology that breaks the first time a hop is added.
//
// The answer is stored on the CONTEXT, never written back to r.RemoteAddr. That
// is the difference between this and RealIP: a value an attacker can rename by
// sending a header stops being the value every downstream reader trusts, and
// stops being the fact about the connection that anything reading r.RemoteAddr
// later would take it for. r.RemoteAddr stays what net/http put there.
//
// Two cases fall back to the peer rather than to anything in a header:
//
//   - every entry classified as a trusted proxy, which means the chain contains
//     nothing lever could attribute a client to; and
//   - no parseable entry at all. An entry that will not parse cannot be
//     classified, so it is skipped rather than taken: an attacker writes to the
//     LEFT of the trusted hops, so a resolver that aborted on the first
//     unparseable entry would be steered by the one entry it controls.
//
// The port is KEPT on the fallback — r.RemoteAddr verbatim, "192.0.2.1:1234" and
// not "192.0.2.1" — and that is a policy rather than an oversight. Stripping it
// would change the granularity of every address-keyed budget: many clients behind
// one NAT would collapse onto a single bare address and share one bucket, which
// is a stricter bound on legitimate users than anybody asked for and a looser one
// on nobody. An ephemeral source port is also not more identifying than the
// address it is attached to.
// TestClaimBudgetAsksTheLimiterForTheClientAddressAndNow pins the shape through
// the claim budget's key.
//
// trusted is COPIED, not held: the slice comes from a Config the process lives as
// long as the middleware does, and a caller that widened it in place would
// otherwise have made every client a trusted proxy without touching lever.
//
// An empty trusted means trust nothing, which is the default with no
// LEVER_TRUSTED_PROXIES set and is what makes this safe to mount unconditionally.
//
// A malformed prefix is a CONFIG error and never a panic at request time. It
// cannot arrive from a loaded config: internal/config's parseTrustedProxies runs
// netip.ParsePrefix over every element and refuses the whole boot on one it
// cannot parse, which is what internal/config's
// TestLoadTrustedProxiesRejectsWhatItCannotParse pins. The resolver is the second
// gate for a Config a caller assembles by hand, and it stays a gate rather than a
// panic by construction: an address that fails to parse matches no prefix, so the
// worst a bad entry can do is be ignored.
func resolveClientIP(trusted []netip.Prefix) func(http.Handler) http.Handler {
	allowlist := make([]netip.Prefix, len(trusted))
	copy(allowlist, trusted)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// The peer's ADDRESS, for matching against the allowlist: the port
			// is not part of any prefix an operator would write.
			peerHost, _, err := net.SplitHostPort(r.RemoteAddr)
			if err != nil {
				// A RemoteAddr with no port, which net/http does not produce.
				// The raw value stands in rather than an error, because the
				// contract below is that the answer is never a panic.
				peerHost = r.RemoteAddr
			}

			// The fallback is r.RemoteAddr VERBATIM, port included — see the
			// doc comment for why that is policy rather than an oversight.
			addr := r.RemoteAddr
			if peerTrusted(peerHost, allowlist) {
				if resolved := rightmostUntrusted(r.Header.Values(xffHeader), allowlist); resolved != "" {
					addr = resolved
				}
			}

			next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), contextKeyClientIPValue, addr)))
		})
	}
}

// peerTrusted reports whether addr falls inside one of the configured prefixes.
//
// A peer that will not parse matches nothing, which is the fail-closed direction:
// it leaves the headers unbelieved rather than handing every caller lever's
// trust. netip.Prefix.Contains is a range test on two parsed addresses, so an
// IPv6 prefix against an IPv4 peer is a plain "no" and not a panic.
func peerTrusted(addr string, allowlist []netip.Prefix) bool {
	if len(allowlist) == 0 {
		return false
	}
	peer, err := netip.ParseAddr(addr)
	if err != nil {
		return false
	}
	for _, prefix := range allowlist {
		if prefix.Contains(peer) {
			return true
		}
	}
	return false
}

// rightmostUntrusted walks comma-separated X-Forwarded-For from the right and
// returns the first entry that is not a trusted proxy, or "" when every entry is
// one or none parses.
//
// header holds every X-Forwarded-For header on the request rather than just the
// first: a client that sent two would otherwise have the second header's entries
// walked as though a proxy had written them.
//
// The walk takes entries in strict reverse: the LAST header's LAST entry first,
// then leftwards through it, then the previous header's last entry. That ordering
// is the rule and not a convenience — the rightmost entry in the request is the
// position a proxy appends to, which is the only position lever was told to
// believe. It is written as an explicit reverse index loop rather than as a
// reversed copy of header, because http.Header.Values returns a slice that
// SHARES the header's backing array: reversing it in place would reorder the
// request's own header map for every later reader of that request.
func rightmostUntrusted(header []string, allowlist []netip.Prefix) string {
	for i := len(header) - 1; i >= 0; i-- {
		entries := strings.Split(header[i], ",")
		for j := len(entries) - 1; j >= 0; j-- {
			entry := strings.TrimSpace(entries[j])
			if entry == "" {
				// A proxy that wrote an empty element. Not an address, so not a
				// candidate: taking it would blank the log field and the budget
				// key for a request that had a perfectly good address.
				continue
			}
			host, _, err := net.SplitHostPort(entry)
			if err != nil {
				// Either a bare address — which is what a proxy writes when it
				// has no port to report — or something unparseable. Try it as an
				// address before giving up on it.
				host = entry
			}
			if _, err := netip.ParseAddr(host); err != nil {
				// Unclassifiable, so skipped rather than taken: see
				// resolveClientIP's doc comment.
				continue
			}
			if peerTrusted(host, allowlist) {
				continue
			}
			return host
		}
	}
	return ""
}
