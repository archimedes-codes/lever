package config

import (
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// These tests cover the six keys the OIDC front door adds: the provider list, the
// trusted-proxy allowlist, the login budget and the two session lifetimes. They live
// here rather than in config_test.go because that file is already at the 600-line
// tripwire, and AGENTS.md's rule is to split along the seam rather than append to it.
// fakeEnv is shared from config_test.go; the provider constants below name the values
// the leak sweep looks for.
const (
	// oidcSecretsAreNeverLogged are the two client secrets every test below
	// configures, so one sweep can assert neither reaches Safe().
	testOIDCSecret     = "oidc-client-secret-DO-NOT-LOG"
	testSecondSecret   = "another-secret-DO-NOT-LOG"
	testProviderLabels = "authentik|Archimedes SSO|https://sso.example.com/application/o/lever/|lever-rp|oidc-client-secret-DO-NOT-LOG;github|GitHub|https://accounts.google.com|lever-client|another-secret-DO-NOT-LOG"
)

func TestLoadDefaultsForTheFrontDoor(t *testing.T) {
	// THE BOOTS-WITH-NOTHING-CONFIGURED PROPERTY. No OIDC env at all must load
	// cleanly and leave OIDCProviders empty, so lever serves /healthz with no
	// identity provider configured. The other three defaults are what a
	// deployment gets if it never thinks about the front door.
	cfg, err := load(fakeEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("load() with an empty environment returned an error: %v", err)
	}

	if len(cfg.OIDCProviders) != 0 {
		t.Errorf("OIDCProviders = %+v with no LEVER_OIDC_PROVIDERS set, want empty "+
			"(lever must boot with OIDC unconfigured)", cfg.OIDCProviders)
	}
	if len(cfg.TrustedProxies) != 0 {
		t.Errorf("TrustedProxies = %v with no LEVER_TRUSTED_PROXIES set, want empty "+
			"(trust nothing until an operator configures a hop)", cfg.TrustedProxies)
	}
	if cfg.LoginBurst != 20 {
		t.Errorf("LoginBurst = %d, want the default 20", cfg.LoginBurst)
	}
	if cfg.LoginInterval != time.Minute {
		t.Errorf("LoginInterval = %v, want the default 1m", cfg.LoginInterval)
	}
	if cfg.SessionTTL != 24*time.Hour {
		t.Errorf("SessionTTL = %v, want the default 24h", cfg.SessionTTL)
	}
	if cfg.SessionSweepInterval != time.Hour {
		t.Errorf("SessionSweepInterval = %v, want the default 1h", cfg.SessionSweepInterval)
	}
}

func TestLoadReadsEveryFrontDoorVariable(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{
		"LEVER_TRUSTED_PROXIES":        "10.0.0.0/8, 192.168.1.7/32",
		"LEVER_LOGIN_BURST":            "5",
		"LEVER_LOGIN_INTERVAL":         "30s",
		"LEVER_OIDC_PROVIDERS":         testProviderLabels,
		"LEVER_SESSION_TTL":            "12h",
		"LEVER_SESSION_SWEEP_INTERVAL": "15m",
	}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}

	if len(cfg.TrustedProxies) != 2 {
		t.Fatalf("TrustedProxies = %v, want two prefixes", cfg.TrustedProxies)
	}
	wantPrefixes := []netip.Prefix{
		netip.MustParsePrefix("10.0.0.0/8"),
		netip.MustParsePrefix("192.168.1.7/32"),
	}
	for i, want := range wantPrefixes {
		if cfg.TrustedProxies[i] != want {
			t.Errorf("TrustedProxies[%d] = %v, want %v", i, cfg.TrustedProxies[i], want)
		}
	}

	if cfg.LoginBurst != 5 {
		t.Errorf("LoginBurst = %d, want 5", cfg.LoginBurst)
	}
	if cfg.LoginInterval != 30*time.Second {
		t.Errorf("LoginInterval = %v, want 30s", cfg.LoginInterval)
	}
	if cfg.SessionTTL != 12*time.Hour {
		t.Errorf("SessionTTL = %v, want 12h", cfg.SessionTTL)
	}
	if cfg.SessionSweepInterval != 15*time.Minute {
		t.Errorf("SessionSweepInterval = %v, want 15m", cfg.SessionSweepInterval)
	}

	if len(cfg.OIDCProviders) != 2 {
		t.Fatalf("OIDCProviders = %+v, want two providers", cfg.OIDCProviders)
	}
	first := cfg.OIDCProviders[0]
	if first.Label != "authentik" {
		t.Errorf("OIDCProviders[0].Label = %q, want %q", first.Label, "authentik")
	}
	if first.Name != "Archimedes SSO" {
		t.Errorf("OIDCProviders[0].Name = %q, want %q", first.Name, "Archimedes SSO")
	}
	if first.Issuer != "https://sso.example.com/application/o/lever/" {
		t.Errorf("OIDCProviders[0].Issuer = %q, want the discovery URL", first.Issuer)
	}
	if first.ClientID != "lever-rp" {
		t.Errorf("OIDCProviders[0].ClientID = %q, want %q", first.ClientID, "lever-rp")
	}
	if first.ClientSecret != testOIDCSecret {
		t.Errorf("OIDCProviders[0].ClientSecret was not loaded intact, want the configured secret")
	}
	if cfg.OIDCProviders[1].Label != "github" {
		t.Errorf("OIDCProviders[1].Label = %q, want %q", cfg.OIDCProviders[1].Label, "github")
	}
}

func TestLoadOIDCProviderListParsing(t *testing.T) {
	tests := []struct {
		name      string
		env       map[string]string
		wantKey   string
		wantMsg   string
		wantCount int
	}{
		{
			name:      "one well-formed group",
			env:       map[string]string{"LEVER_OIDC_PROVIDERS": "authentik|SSO|https://sso.example.com|id|secret"},
			wantCount: 1,
		},
		{
			name:      "a public client may omit its secret",
			env:       map[string]string{"LEVER_OIDC_PROVIDERS": "authentik|SSO|https://sso.example.com|id|"},
			wantCount: 1,
		},
		{
			name:      "surrounding whitespace inside a group is trimmed",
			env:       map[string]string{"LEVER_OIDC_PROVIDERS": " authentik | SSO | https://sso.example.com | id | secret "},
			wantCount: 1,
		},
		{
			name:    "a list of only separators is rejected",
			env:     map[string]string{"LEVER_OIDC_PROVIDERS": ";;"},
			wantKey: "LEVER_OIDC_PROVIDERS",
			wantMsg: "provider 2 is empty",
		},
		{
			name:    "a group with too few fields is rejected",
			env:     map[string]string{"LEVER_OIDC_PROVIDERS": "authentik|SSO|https://sso.example.com"},
			wantKey: "LEVER_OIDC_PROVIDERS",
			wantMsg: "has 3 fields, want 5",
		},
		{
			name:    "a group with too many fields is rejected",
			env:     map[string]string{"LEVER_OIDC_PROVIDERS": "a|b|https://sso.example.com|c|d|e"},
			wantKey: "LEVER_OIDC_PROVIDERS",
			wantMsg: "has 6 fields, want 5",
		},
		{
			name:    "an empty label is rejected",
			env:     map[string]string{"LEVER_OIDC_PROVIDERS": "|SSO|https://sso.example.com|id|secret"},
			wantKey: "LEVER_OIDC_PROVIDERS",
			wantMsg: "label",
		},
		{
			name:    "an empty client id is rejected",
			env:     map[string]string{"LEVER_OIDC_PROVIDERS": "authentik|SSO|https://sso.example.com||secret"},
			wantKey: "LEVER_OIDC_PROVIDERS",
			wantMsg: "client",
		},
		{
			name:    "a duplicate label is rejected, because the collision is silent",
			env:     map[string]string{"LEVER_OIDC_PROVIDERS": "authentik|One|https://a.example.com|i1|s1;authentik|Two|https://b.example.com|i2|s2"},
			wantKey: "LEVER_OIDC_PROVIDERS",
			wantMsg: "authentik",
		},
		{
			name:    "an issuer that is not a URL is rejected",
			env:     map[string]string{"LEVER_OIDC_PROVIDERS": "authentik|SSO|not-a-url|id|secret"},
			wantKey: "LEVER_OIDC_PROVIDERS",
			wantMsg: "issuer",
		},
		{
			name:    "a relative issuer is rejected",
			env:     map[string]string{"LEVER_OIDC_PROVIDERS": "authentik|SSO|/application/o/lever/|id|secret"},
			wantKey: "LEVER_OIDC_PROVIDERS",
			wantMsg: "issuer",
		},
		{
			name:    "a plain-HTTP issuer is rejected outside dev",
			env:     map[string]string{"LEVER_OIDC_PROVIDERS": "authentik|SSO|http://sso.example.com|id|secret", "LEVER_ENV": "prod"},
			wantKey: "LEVER_OIDC_PROVIDERS",
			wantMsg: "https",
		},
		{
			name:      "a plain-HTTP issuer is accepted in dev, for a local IdP",
			env:       map[string]string{"LEVER_OIDC_PROVIDERS": "authentik|SSO|http://localhost:9000|id|secret", "LEVER_ENV": "dev"},
			wantCount: 1,
		},
		{
			name:    "the offending error never echoes the client secret",
			env:     map[string]string{"LEVER_OIDC_PROVIDERS": "authentik|SSO|not-a-url|id|" + testOIDCSecret},
			wantKey: "LEVER_OIDC_PROVIDERS",
			wantMsg: "issuer",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := load(fakeEnv(tc.env))

			if tc.wantMsg != "" {
				if err == nil {
					t.Fatalf("load() with %v returned no error, want one naming %s and %q",
						tc.env, tc.wantKey, tc.wantMsg)
				}
				var cfgErr *Error
				if !errors.As(err, &cfgErr) {
					t.Fatalf("load() returned %T (%v), want the typed *Error", err, err)
				}
				if cfgErr.Key != tc.wantKey {
					t.Errorf("Error.Key = %q, want %q", cfgErr.Key, tc.wantKey)
				}
				if !strings.Contains(err.Error(), tc.wantMsg) {
					t.Errorf("error %q does not contain %q", err.Error(), tc.wantMsg)
				}
				// A validation failure must not name the secret it was parsing.
				if strings.Contains(err.Error(), testOIDCSecret) {
					t.Errorf("error %q echoes the client secret", err.Error())
				}
				return
			}

			if err != nil {
				t.Fatalf("load() with %v returned an unexpected error: %v", tc.env, err)
			}
			if len(cfg.OIDCProviders) != tc.wantCount {
				t.Errorf("OIDCProviders = %+v, want %d", cfg.OIDCProviders, tc.wantCount)
			}
		})
	}
}

func TestLoadTrustedProxiesRejectsWhatItCannotParse(t *testing.T) {
	// The client address an abuse control is keyed on is only as trustworthy as
	// the hop that resolved it, so a malformed allowlist is a startup error
	// rather than a prefix that silently never matches.
	tests := []struct {
		name    string
		value   string
		wantMsg string
	}{
		{"not a CIDR", "10.0.0.1", "CIDR"},
		{"a bare hostname", "proxy.internal", "CIDR"},
		{"an interior empty element", "10.0.0.0/8,,192.168.0.0/16", "element 2 is empty"},
		{"an out-of-range prefix length", "10.0.0.0/33", "CIDR"},
		{"a netmask rather than a prefix length", "10.0.0.0/255.0.0.0", "CIDR"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(fakeEnv(map[string]string{"LEVER_TRUSTED_PROXIES": tc.value}))
			if err == nil {
				t.Fatalf("load() with LEVER_TRUSTED_PROXIES=%q returned no error, want one", tc.value)
			}
			var cfgErr *Error
			if !errors.As(err, &cfgErr) {
				t.Fatalf("load() returned %T (%v), want the typed *Error", err, err)
			}
			if cfgErr.Key != "LEVER_TRUSTED_PROXIES" {
				t.Errorf("Error.Key = %q, want LEVER_TRUSTED_PROXIES", cfgErr.Key)
			}
			if !strings.Contains(err.Error(), tc.wantMsg) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.wantMsg)
			}
		})
	}
}

func TestLoadLoginBudgetRejectsWhatItCannotUse(t *testing.T) {
	// Zero disables the budget, so it must be accepted; negative is a typo and
	// a negative interval would make the limiter deny everything.
	tests := []struct {
		name    string
		env     map[string]string
		wantMsg string
	}{
		{"a negative burst", map[string]string{"LEVER_LOGIN_BURST": "-1"}, "negative"},
		{"a non-numeric burst", map[string]string{"LEVER_LOGIN_BURST": "many"}, "number"},
		{"a negative interval", map[string]string{"LEVER_LOGIN_INTERVAL": "-1m"}, "negative"},
		{"an unparseable interval", map[string]string{"LEVER_LOGIN_INTERVAL": "soon"}, "duration"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(fakeEnv(tc.env))
			if err == nil {
				t.Fatalf("load() with %v returned no error, want one", tc.env)
			}
			if !strings.Contains(err.Error(), tc.wantMsg) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.wantMsg)
			}
		})
	}
}

func TestLoadSessionTTLMustBePositive(t *testing.T) {
	// A zero or negative TTL would mint a session that is already expired, which
	// is a login loop rather than an error an operator can read. Unlike the login
	// budget, zero is NOT "off" here: there is no such thing as a session that
	// never expires in a schema whose column is NOT NULL.
	tests := []struct {
		name    string
		env     map[string]string
		wantMsg string
	}{
		{"a zero TTL", map[string]string{"LEVER_SESSION_TTL": "0"}, "greater than zero"},
		{"a negative TTL", map[string]string{"LEVER_SESSION_TTL": "-1h"}, "greater than zero"},
		{"an unparseable TTL", map[string]string{"LEVER_SESSION_TTL": "a day"}, "duration"},
		{"a zero sweep interval", map[string]string{"LEVER_SESSION_SWEEP_INTERVAL": "0"}, "greater than zero"},
		{"a negative sweep interval", map[string]string{"LEVER_SESSION_SWEEP_INTERVAL": "-5m"}, "greater than zero"},
		{"an unparseable sweep interval", map[string]string{"LEVER_SESSION_SWEEP_INTERVAL": "hourly"}, "duration"},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			_, err := load(fakeEnv(tc.env))
			if err == nil {
				t.Fatalf("load() with %v returned no error, want one", tc.env)
			}
			if !strings.Contains(err.Error(), tc.wantMsg) {
				t.Errorf("error %q does not contain %q", err.Error(), tc.wantMsg)
			}
		})
	}
}

func TestLoginBudgetZeroDisablesIt(t *testing.T) {
	// Zero is the documented off switch for both keys, so the loader must accept
	// it rather than reject it the way it rejects the session TTL's zero.
	cfg, err := load(fakeEnv(map[string]string{"LEVER_LOGIN_BURST": "0", "LEVER_LOGIN_INTERVAL": "0s"}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if cfg.LoginBurst != 0 || cfg.LoginInterval != 0 {
		t.Errorf("LoginBurst/LoginInterval = %d/%v, want 0/0 (disabled)", cfg.LoginBurst, cfg.LoginInterval)
	}
}

func TestSafeMasksEveryOIDCClientSecret(t *testing.T) {
	// THE MOST IMPORTANT ASSERTION IN THIS FILE. cmd/lever's logStartup prints
	// cfg.Safe() at Info on every boot, so a secret that Safe() forgets to mask
	// is written to the journal in plaintext. TestSafeMasksSecrets in
	// config_test.go sweeps the SMTP and database secrets; this extends the sweep
	// to the OIDC ones rather than editing that test, which is already at its
	// line budget.
	cfg, err := load(fakeEnv(map[string]string{
		"LEVER_OIDC_PROVIDERS": testProviderLabels,
		"LEVER_ENV":            "prod",
		// Loopback on purpose, and NOT decoration: the prod-exposure guard
		// (config_prod.go) refuses prod on a listener that is not loopback
		// unless the base URL is https or a proxy is declared, and this test's
		// subject is Safe() masking OIDC secrets — not the topology. Removing
		// this line turns the test into a guard refusal, not a masking failure.
		"LEVER_ADDRESS": "127.0.0.1:9999",
	}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}

	safe := cfg.Safe()
	// The two configured secrets, and a fragment of each. A secret Safe() forgets
	// to mask is written to the journal in plaintext on every boot, so the sweep
	// checks the fragments too: a renderer that truncated rather than masked
	// would still pass a whole-value check.
	for _, secret := range []string{
		testOIDCSecret,
		testSecondSecret,
		testOIDCSecret[:len("oidc-client")],
		testSecondSecret[:len("another-secret")],
	} {
		for key, val := range safe {
			if strings.Contains(val, secret) {
				t.Errorf("Safe()[%q] = %q leaks the client secret %q; a secret missing from "+
					"Safe() is logged in plaintext by logStartup", key, val, secret)
			}
		}
	}

	// The provider list must still be VISIBLE -- an operator has to be able to
	// see which providers are configured and which discovery URLs they point at,
	// with only the secret masked. Masking the whole variable would satisfy the
	// sweep above and hide the one line an incident thread needs.
	rendered := safe["LEVER_OIDC_PROVIDERS"]
	if rendered == "" {
		t.Fatal(`Safe()["LEVER_OIDC_PROVIDERS"] is empty, want one line per provider`)
	}
	for _, want := range []string{"authentik", "github", "https://sso.example.com", "lever-rp"} {
		if !strings.Contains(rendered, want) {
			t.Errorf(`Safe()["LEVER_OIDC_PROVIDERS"] = %q, missing %q: the startup line must `+
				"show what is configured, with only the secret masked", rendered, want)
		}
	}
	if strings.Count(rendered, "authentik") < 1 || strings.Count(rendered, "github") < 1 {
		t.Errorf(`Safe()["LEVER_OIDC_PROVIDERS"] = %q, want both providers listed`, rendered)
	}
}

func TestSafeRendersTheFrontDoorKeys(t *testing.T) {
	cfg, err := load(fakeEnv(map[string]string{
		"LEVER_TRUSTED_PROXIES":        "10.0.0.0/8",
		"LEVER_LOGIN_BURST":            "7",
		"LEVER_LOGIN_INTERVAL":         "45s",
		"LEVER_SESSION_TTL":            "6h",
		"LEVER_SESSION_SWEEP_INTERVAL": "20m",
	}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}

	safe := cfg.Safe()
	for key, want := range map[string]string{
		"LEVER_TRUSTED_PROXIES":        "10.0.0.0/8",
		"LEVER_LOGIN_BURST":            "7",
		"LEVER_LOGIN_INTERVAL":         "45s",
		"LEVER_SESSION_TTL":            "6h0m0s",
		"LEVER_SESSION_SWEEP_INTERVAL": "20m0s",
	} {
		if got, ok := safe[key]; !ok {
			t.Errorf("Safe() dropped %s, want it present", key)
		} else if got != want {
			t.Errorf("Safe()[%q] = %q, want %q", key, got, want)
		}
	}
}

func TestSafeReportsUnsetFrontDoorKeys(t *testing.T) {
	// An unconfigured front door must read as unconfigured on the startup line,
	// in the same [set]/[unset] shape the SMTP secret already uses -- not as an
	// empty string, which is indistinguishable from "configured to nothing".
	cfg, err := load(fakeEnv(map[string]string{}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}

	safe := cfg.Safe()
	if got := safe["LEVER_TRUSTED_PROXIES"]; got != unset {
		t.Errorf("Safe()[LEVER_TRUSTED_PROXIES] = %q with none configured, want %q", got, unset)
	}
	if got := safe["LEVER_OIDC_PROVIDERS"]; got != unset {
		t.Errorf("Safe()[LEVER_OIDC_PROVIDERS] = %q with no providers, want %q", got, unset)
	}
}

func TestEmptyFrontDoorVariablesKeepTheDefaults(t *testing.T) {
	// loader.field skips "" before it trims, so a blank line in a systemd
	// EnvironmentFile leaves the default rather than reading as "disable".
	cfg, err := load(fakeEnv(map[string]string{
		"LEVER_LOGIN_BURST":            "",
		"LEVER_LOGIN_INTERVAL":         "",
		"LEVER_SESSION_TTL":            "",
		"LEVER_SESSION_SWEEP_INTERVAL": "",
		"LEVER_OIDC_PROVIDERS":         "",
		"LEVER_TRUSTED_PROXIES":        "",
	}))
	if err != nil {
		t.Fatalf("load() returned an unexpected error: %v", err)
	}
	if cfg.LoginBurst != 20 || cfg.LoginInterval != time.Minute {
		t.Errorf("empty login variables changed the defaults: burst=%d interval=%v",
			cfg.LoginBurst, cfg.LoginInterval)
	}
	if cfg.SessionTTL != 24*time.Hour || cfg.SessionSweepInterval != time.Hour {
		t.Errorf("empty session variables changed the defaults: ttl=%v sweep=%v",
			cfg.SessionTTL, cfg.SessionSweepInterval)
	}
	if len(cfg.OIDCProviders) != 0 || len(cfg.TrustedProxies) != 0 {
		t.Error("empty provider/proxy variables produced values, want both empty")
	}
}

func TestOIDCProviderConfigured(t *testing.T) {
	// The shape a later task branches on: no providers means the front door is
	// off, and that must be answerable without inspecting the slice.
	if (OIDCProvider{}).Configured() {
		t.Error("OIDCProvider{}.Configured() = true, want false")
	}
	p := OIDCProvider{Label: "authentik", Name: "SSO", Issuer: "https://sso.example.com", ClientID: "id"}
	if !p.Configured() {
		t.Error("a provider with label, issuer and client id reports Configured() = false, want true")
	}
}
