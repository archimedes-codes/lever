// The prod-exposure guard's tests, mirroring config_prod.go: every case here
// drives checkProdExposure directly, because it takes a *Config and so needs no
// env fixture. The end-to-end cases through load live in config_test.go.
package config

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
)

// prodCfg builds a Config shaped like a prod load that got as far as the
// guard: every per-variable value valid, the question here being only how the
// fields the guard reads compose. It takes the RESOLVED base URL, which is all
// the guard reads: a row whose BaseURL is load()'s loopback default is
// indistinguishable here from one an operator typed, and since the guard lost
// the removed baseURLSet rule — the sixth rule of an earlier draft, which
// accepted a boot on LEVER_BASE_URL's PROVENANCE — that is the point: the
// listener decides, not the URL's provenance.
func prodCfg(address, baseURL string, proxies ...netip.Prefix) *Config {
	return &Config{
		Env:            EnvProd,
		Address:        address,
		BaseURL:        baseURL,
		TrustedProxies: proxies,
	}
}

func TestCheckProdExposure(t *testing.T) {
	// The escapes the Detail must name. A refusal that cannot be acted on is
	// just a boot failure, so these substrings are asserted on every refusal.
	//
	// Five strings, and they must stay DISTINCT ACTIONS: one clause each, so
	// deleting a clause reddens this slice. They used to name only three, and
	// the third was a restatement of the first — "set LEVER_TRUSTED_PROXIES if the
	// proxy is on this host" implied a same-host switch that does not exist, while
	// the escape that keeps the shipped default went unmentioned: a loopback BIND.
	escapes := []string{
		"reverse proxy",   // put one in front: it terminates TLS
		"https://",        // or point the base URL at the encrypted URL
		keyTrustedProxies, // or declare the proxy lever sits behind
		keyAddress,        // or bind the listener to loopback, e.g. 127.0.0.1:8080
		"127.0.0.1",       // ... and name the loopback address itself, not just the variable
	}

	tests := []struct {
		name    string
		cfg     *Config
		wantErr bool
	}{
		{
			// The quickstart boot test: LEVER_ENV defaults to dev, and the
			// documented quickstart is plaintext on purpose.
			name:    "dev env with everything plaintext is accepted",
			cfg:     &Config{Env: EnvDev, Address: ":8080", BaseURL: "http://localhost:8080"},
			wantErr: false,
		},
		{
			// The env gate comes first: an unknown env is load()'s problem,
			// reported by the per-variable checks before this guard runs.
			name:    "unknown env is not this guard's to judge",
			cfg:     &Config{Env: "staging", Address: ":8080", BaseURL: "http://x"},
			wantErr: false,
		},
		{
			// https at the base URL settles it whatever the listener does.
			name:    "prod with an https base URL is accepted on any listener",
			cfg:     prodCfg(":8080", "https://lever.example.com"),
			wantErr: false,
		},
		{
			name:    "prod with an https base URL on a loopback listener",
			cfg:     prodCfg("127.0.0.1:8080", "https://lever.example.com"),
			wantErr: false,
		},
		{
			// A declared proxy IS the answer to "is the plaintext leg
			// protected"; lever cannot see the network, so the operator's
			// declaration settles it.
			name: "prod plaintext is accepted when proxies are declared",
			cfg: prodCfg(":8080", "http://lever.example.com",
				netip.MustParsePrefix("10.0.0.0/8")),
			wantErr: false,
		},
		{
			// The same-host-proxy topology: nginx on the host terminates TLS,
			// lever is bound to loopback so nothing off-host can reach the
			// plaintext leg.
			name:    "prod plaintext is accepted on an IPv4 loopback listener",
			cfg:     prodCfg("127.0.0.1:8080", "http://lever.example.com"),
			wantErr: false,
		},
		{
			name:    "prod plaintext is accepted on an IPv6 loopback listener",
			cfg:     prodCfg("[::1]:8080", "http://lever.example.com"),
			wantErr: false,
		},
		{
			name:    "prod plaintext is accepted on a localhost listener",
			cfg:     prodCfg("localhost:8080", "http://lever.example.com"),
			wantErr: false,
		},
		{
			name:    "prod plaintext is accepted on a mixed-case localhost listener",
			cfg:     prodCfg("LocalHost:8080", "http://lever.example.com"),
			wantErr: false,
		},
		{
			// THE REGRESSION THIS FILE EXISTS FOR. prod + the DEFAULT
			// listener + the default base URL (an unset LEVER_BASE_URL, so
			// the loopback default stands) + no declared proxy is REFUSED.
			// ":8080" means every interface, so clients can be reached in
			// plaintext off-host, and that is the configuration the card's
			// done-when names. The loopback default is no excuse: the
			// exposure is reachability in plaintext on every interface, not
			// the base URL's host.
			name:    "prod with the unconfigured boot and the default listener is refused",
			cfg:     prodCfg(":8080", "http://localhost:8080"),
			wantErr: true,
		},
		{
			// THE SAME SHAPE WITH THE LISTENER LOOPBACK, which is the case
			// the guard now decides on the listener alone: the base URL is
			// identical, and the removed baseURLSet rule used to reach this
			// same answer by reading the URL's provenance instead.
			name:    "prod with the unconfigured boot on a loopback listener is accepted",
			cfg:     prodCfg("127.0.0.1:8080", "http://localhost:8080"),
			wantErr: false,
		},
		{
			// THE DEFAULT LISTENER, CONFIGURED URL. ":8080" means every
			// interface, not loopback, and this is the composition the whole
			// guard exists for: prod + the default listener + a plaintext
			// base URL that was actually configured + no declared proxy.
			name:    "prod plaintext on the default :8080 listener is refused",
			cfg:     prodCfg(":8080", "http://lever.example.com"),
			wantErr: true,
		},
		{
			// The empty address the guard is handed directly. load() cannot
			// produce it (validateAddress rejects a portless value, and the
			// default stands when the variable is unset), but the helper
			// treats "" as every-interface too.
			name:    "prod plaintext on an empty address is refused",
			cfg:     prodCfg("", "http://lever.example.com"),
			wantErr: true,
		},
		{
			name:    "prod plaintext on 0.0.0.0 is refused (not loopback)",
			cfg:     prodCfg("0.0.0.0:8080", "http://lever.example.com"),
			wantErr: true,
		},
		{
			// 192.0.2.0/24 is TEST-NET-1: routable-looking, not loopback.
			name:    "prod plaintext on a routable address is refused",
			cfg:     prodCfg("192.0.2.1:8080", "http://lever.example.com"),
			wantErr: true,
		},
		{
			// The counter-intuitive pair, first half: the base URL's OWN host
			// is irrelevant. A loopback base URL does not save a listener on
			// every interface.
			name:    "prod with a loopback base URL on the default listener is refused",
			cfg:     prodCfg(":8080", "http://127.0.0.1:8080"),
			wantErr: true,
		},
		{
			// The counter-intuitive pair, second half: an off-host base URL
			// is ADMITTED when the listener is loopback. The plaintext leg is
			// contained to this host by the BIND, not by the URL.
			name:    "prod with an off-host base URL on a loopback listener is accepted",
			cfg:     prodCfg("127.0.0.1:8080", "http://lever.example.com"),
			wantErr: false,
		},
		{
			// The right answer is ACCEPTED because url.Parse lowercases URL.Scheme,
			// so an operator who typed HTTPS:// still satisfies the https rule —
			// the case-sensitivity lives in the URL parser, not in this guard.
			name:    "prod with an upper-case HTTPS scheme is accepted",
			cfg:     prodCfg(":8080", "HTTPS://lever.example.com"),
			wantErr: false,
		},
		{
			// Accepted because netip unmaps a 4-in-6 address and IsLoopback() is
			// true for it, so the IPv4-mapped loopback bind counts as loopback.
			name:    "prod plaintext on an IPv4-mapped IPv6 loopback listener is accepted",
			cfg:     prodCfg("[::ffff:127.0.0.1]:8080", "http://lever.example.com"),
			wantErr: false,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := checkProdExposure(tc.cfg)
			if tc.wantErr && err == nil {
				t.Fatalf("checkProdExposure() = nil, want an error on %s", keyBaseURL)
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("checkProdExposure() = %v, want nil", err)
			}
			if err == nil {
				return
			}

			var cfgErr *Error
			if !errors.As(err, &cfgErr) {
				t.Fatalf("error %v is not a *config.Error", err)
			}
			if cfgErr.Key != keyBaseURL {
				t.Errorf("Error.Key = %q, want %q", cfgErr.Key, keyBaseURL)
			}
			if cfgErr.Reason != ReasonInvalid {
				t.Errorf("Error.Reason = %q, want %q", cfgErr.Reason, ReasonInvalid)
			}
			if cfgErr.Value != tc.cfg.BaseURL {
				t.Errorf("Error.Value = %q, want the offending base URL %q", cfgErr.Value, tc.cfg.BaseURL)
			}
			msg := err.Error()
			if !strings.Contains(msg, "must be https://") {
				t.Errorf("error %q does not state the rule", msg)
			}
			for _, escape := range escapes {
				if !strings.Contains(msg, escape) {
					t.Errorf("error %q does not name an escape hatch (%q)", msg, escape)
				}
			}
		})
	}
}

func TestIsLoopbackHost(t *testing.T) {
	// The helper takes a full ADDRESS and splits the port off itself, so the
	// rows are address-shaped. The portless rows pin the fallback: when the
	// split errors, the raw value is judged as-is.
	tests := []struct {
		address string
		want    bool
	}{
		// The empty host is every interface, never loopback. This is the
		// single most important row: SplitHostPort(":8080") returns an empty
		// host and a NIL error, so the empty host ARRIVES here rather than
		// erroring first, and treating it as safe would invert the whole
		// guard.
		{":8080", false},
		{"", false},
		{"127.0.0.1:8080", true},
		{"127.8.9.10:8080", true}, // 127.0.0.0/8 is all loopback, not just .0.1
		{"[::1]:8080", true},
		{"localhost:8080", true},
		{"LocalHost:8080", true},
		{"0.0.0.0:8080", false},
		{"192.0.2.1:8080", false},
		{"lever.example.com:8080", false},
		// The portless fallback path: the split errors, the raw value is
		// parsed and judged directly.
		{"127.0.0.1", true},
		{"::1", true},
		{"localhost", true},
		{"192.0.2.1", false},
	}
	for _, tc := range tests {
		if got := isLoopbackHost(tc.address); got != tc.want {
			t.Errorf("isLoopbackHost(%q) = %v, want %v", tc.address, got, tc.want)
		}
	}
}
