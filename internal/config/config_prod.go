// The prod-exposure contract: the cross-field rule that turns LEVER_ENV=prod
// from a label into a refusal. One subject, mirroring config_prod_test.go.
//
// load() calls checkProdExposure after every per-variable check has run, in
// the same shape as the SMTP cross-field guard at the end of config_load.go:
// it assigns l.err only when l.err == nil, so an earlier per-variable error is
// never overwritten by this one.

package config

import (
	"net"
	"net/netip"
	"net/url"
	"strings"
)

// checkProdExposure refuses the prod composition lever cannot serve safely:
// clients reachable in plaintext on every interface, no declared proxy, and a
// listener nothing off-host is walled off from. It returns nil when the
// configuration is acceptable.
//
// It takes the whole *Config because the answer is a relationship between four
// fields — Env, Address, BaseURL and TrustedProxies — and not a property of any
// one of them. It deliberately does NOT take a second argument saying whether
// LEVER_BASE_URL arrived in the environment: provenance is not part of the
// threat, and a guard that reads it excuses the unconfigured boot. See "WHY THE
// LISTENER DECIDES, AND NOT THE BASE URL".
//
// The rule, in order — stop at the first accept:
//
//  1. Not prod: nothing to enforce. This is what keeps the documented
//     quickstart booting — Env defaults to EnvDev, and dev's default base URL
//     is plaintext http://localhost:8080 by design.
//  2. TrustedProxies declared: a proxy in front is the operator's answer to
//     "is the plaintext leg protected". lever cannot see the network, so the
//     declaration settles what the process cannot.
//  3. The base URL clients are told to use is https: encrypted at the one place
//     plaintext would otherwise be handed out, whatever the listener says.
//  4. The listener's bind address is loopback: a plaintext base URL is only
//     survivable when nothing off-host can reach the listener at all — the
//     same-host-proxy topology, nginx terminating TLS on the host with lever
//     bound to 127.0.0.1.
//  5. Otherwise refuse, on LEVER_BASE_URL, naming the three ways out.
//
// Rules 1-5 are the card's done-when VERBATIM — "a LEVER_ENV=prod start whose
// published base URL is plaintext, whose listener is not loopback-bound, and
// which declares no trusted proxy fails at startup naming the variable that
// fixes it". They are not an implementation detail to be tidied: removing any
// one of them, merging two of them, or adding a sixth is a scope change that
// needs a card of its own.
//
// WHY THE LISTENER DECIDES, AND NOT THE BASE URL — the exposure is REACHABILITY
// IN PLAINTEXT ON EVERY INTERFACE, and LEVER_ADDRESS is the only field that says
// whether that is true. An unset LEVER_BASE_URL therefore does NOT excuse a
// non-loopback listener: `LEVER_ENV=prod` on its own loads the default
// http://localhost:8080 on the default ":8080" listener, whose empty host means
// every interface, and that is exactly the configuration this guard exists to
// refuse — clients can reach the process in plaintext on any interface while
// `prod` claims stricter behaviour. The base URL half of the old argument is not
// even false: http://localhost:8080 is a URL nothing off-host would be handed in
// plaintext. It is simply about the wrong variable — a loopback URL does not stop
// a client from connecting to the peer address instead, because what the URL
// publishes says nothing about how far lever's listener answers.
//
// This guard once carried a sixth rule doing the opposite — "the operator never
// configured a base URL, so accept", driven by a baseURLSet flag threaded from
// load(). It was the same mistake as inspecting the base URL's host, which the
// next paragraph warns against: it read the provenance of cfg.BaseURL to answer
// a question only cfg.Address can answer, and it accepted the one composition
// the done-when names. It was REMOVED before this card landed, together with
// the flag. Do not reintroduce it, and do not reintroduce the flag to do it.
//
// WHY THE LISTENER CHECK IS ON Address AND NOT ON BaseURL's HOST — do not
// "simplify" this into inspecting the base URL, which would be wrong twice
// over. A loopback BASE URL is refused when the listener is ":8080"
// (every interface): the plaintext leg is reachable off-host even though
// clients were pointed at 127.0.0.1. And an off-host base URL
// (http://lever.example.com) is ADMITTED when the listener is
// "127.0.0.1:8080": that is the same-host-proxy topology, nginx terminating
// TLS on the host and lever bound to loopback, where the listener is
// unreachable off-host so the plaintext is contained. Neither result follows
// from the base URL's own host, which is why the guard reads both variables.
//
// THE REMAINING LIMIT, stated rather than hidden: with LEVER_ENV=prod +
// LEVER_ADDRESS=127.0.0.1:8080 + LEVER_BASE_URL=http://x + no proxies, lever
// STARTS, and will serve device tokens over a plaintext listener that only
// loopback can reach. That is the deliberate trade — the exposure is
// contained to the host, not eliminated. lever cannot do better here:
// config cannot see whether a database is configured in any meaningful sense
// (DatabaseURL is optional by design), so it cannot tell "prod with real
// storage" from "prod on a laptop", and it refuses the composition where the
// plaintext is reachable OFF-host instead of guessing.
func checkProdExposure(cfg *Config) *Error {
	if cfg.Env != EnvProd {
		return nil
	}
	if len(cfg.TrustedProxies) > 0 {
		return nil
	}
	if u, err := url.Parse(cfg.BaseURL); err == nil && u.Scheme == "https" {
		return nil
	}
	// Rule 4: a plaintext leg is survivable only when the listener is loopback,
	// so the plaintext never leaves the host. This is the same-host-proxy
	// topology, and it is the ONLY acceptance a non-https base URL has.
	if isLoopbackHost(cfg.Address) {
		return nil
	}
	return &Error{
		Key:    keyBaseURL,
		Reason: ReasonInvalid,
		Value:  cfg.BaseURL,
		Detail: "must be https:// when LEVER_ENV=prod, because lever serves device " +
			"tokens and never terminates TLS: put a reverse proxy in front and " +
			"declare it with " + keyTrustedProxies + "; or set " + keyBaseURL +
			" to the https:// URL clients use; or bind " + keyAddress +
			" to loopback, e.g. 127.0.0.1:8080, so a same-host proxy can reach " +
			"you and nothing off-host can",
	}
}

// isLoopbackHost reports whether an address's host is loopback — the only
// bind the prod guard accepts a plaintext leg on.
//
// The port is split off and ignored; when the split errors the raw value is
// judged as-is, so a portless address still resolves. That fallback is for
// DIRECT callers of this helper: load() never reaches it portless, because
// validateAddress requires a port and rejects "localhost" as "must be a
// host:port pair" before the guard runs. Accepted: "localhost"
// (case-insensitive) and any address satisfying netip.ParseAddr(...).IsLoopback()
// — 127.0.0.1 and ::1, and the rest of their ranges. Rejected: everything
// else, AND THE EMPTY HOST OUT LOUD: LEVER_ADDRESS=:8080 — the DEFAULT — means
// every interface, not loopback. That is the single most important case in
// this function, because SplitHostPort(":8080") returns an empty host and a
// nil error and netip.ParseAddr("") fails, so the empty host ARRIVES here
// rather than erroring first; treating it as safe would invert the whole
// guard, refusing the contained topologies and admitting the exposure.
func isLoopbackHost(address string) bool {
	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = address
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	if addr, err := netip.ParseAddr(host); err == nil && addr.IsLoopback() {
		return true
	}
	return false
}
