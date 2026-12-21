// The OIDC front door's configuration: the provider list, the trusted-proxy
// allowlist that gives a client address a trustworthy source, and the login
// budget that guards the route which allocates flow state.
//
// This is a second file in internal/config rather than more of config.go, and the
// reason is AGENTS.md's file-size rule read as a design instruction: "interface the
// seam, then split along it". config.go holds only what is cross-cutting and must
// stay in one site — the Config struct, the load() defaults literal, the Safe() map,
// and the non-SMTP key constants. The SMTP group (struct, key constants, loader
// registrations, Safe() entries) lives in config_smtp.go. Everything that parses and
// validates one variable family lives beside its own family, the way internal/store
// splits into store.go plus store_devices.go and store_pairing.go.
//
// Nothing here imports anything of ours: config is a leaf.

package config

import (
	"fmt"
	"net/netip"
	"net/url"
	"strings"
)

// OIDCProvider is one federated identity provider lever will accept.
type OIDCProvider struct {
	// Label is the namespace this provider's subjects are scoped under. It is
	// the key half of users.(oidc_issuer_label, oidc_subject) and is chosen by
	// the operator, never derived from a token — so it is stable across proxy
	// re-hosting, trailing-slash drift and Google's scheme variance.
	// Policy: ONE LABEL PER TRUST ROOT. Two Authentik instances configured
	// under one label collide, and the collision is silent.
	Label string
	// Name is the operator-facing display name shown on the login page.
	Name string
	// Issuer is the provider's issuer URL, used for discovery.
	Issuer string
	// ClientID and ClientSecret are the RP credentials. ClientSecret is a
	// secret: masked in Safe(), never logged, never echoed in an error.
	ClientID     string
	ClientSecret string
}

// Configured reports whether enough of the provider's settings are present for
// discovery to be attempted: an issuer and a client id, and nothing else. The
// label is validated non-empty by parseOIDCProviders, so a value that reached
// here from load() always has one, and an empty client secret is legal rather
// than disqualifying — lever uses PKCE, so a public client needs no secret.
func (p OIDCProvider) Configured() bool {
	return p.Issuer != "" && p.ClientID != ""
}

// The provider list is a semicolon-separated list of pipe-separated groups.
//
// WHY NOT SOMETHING NICER. A nested list does not fit LEVER_-prefixed flat
// environment variables: there is no indexed or dotted form that survives a
// systemd EnvironmentFile, and inventing one would make the variable the most
// awkward thing in the surface for no gain. `|` cannot appear in a URL, a label
// or an OAuth client id, so it is an unambiguous field separator, and `;` cannot
// appear in any of those either.
const (
	// providerGroupSeparator splits the list into providers.
	providerGroupSeparator = ";"
	// providerFieldSeparator splits one provider into its five fields.
	providerFieldSeparator = "|"
	// providerFieldCount is the arity every group must have. The client secret
	// may be empty but the field must be present, so a public client is written
	// with a trailing `|` rather than by omitting the field.
	providerFieldCount = 5
)

// parseOIDCProviders parses LEVER_OIDC_PROVIDERS and reports a typed *Error
// naming key when the value cannot be used. It never echoes a parsed group's
// client secret into the error it returns, because a startup error is logged and
// pasted into issue trackers.
//
// allowPlainHTTP relaxes the issuer scheme to http for EnvDev, where a local
// Identity Provider over plain HTTP is the normal case. In prod every issuer
// must be https: a discovery document fetched over plain HTTP is an
// attacker-controlled document.
func parseOIDCProviders(key, value string, allowPlainHTTP bool) ([]OIDCProvider, error) {
	var providers []OIDCProvider
	seen := make(map[string]int)

	for i, group := range strings.Split(value, providerGroupSeparator) {
		trimmed := strings.TrimSpace(group)
		if trimmed == "" {
			// A trailing separator is a list terminator, not a missing
			// provider; an interior empty group is a typo and is reported.
			if i == 0 || i == strings.Count(value, providerGroupSeparator) {
				continue
			}
			return nil, &Error{
				Key:    key,
				Reason: ReasonInvalid,
				Detail: fmt.Sprintf("provider %d is empty; expected %d %s-separated groups",
					i+1, providerFieldCount, providerFieldSeparator),
			}
		}

		fields := strings.Split(trimmed, providerFieldSeparator)
		if len(fields) != providerFieldCount {
			// Deliberately no Value in the error: the group contains a client
			// secret, and Error.Error() renders Value when it is set.
			return nil, &Error{
				Key:    key,
				Reason: ReasonInvalid,
				Detail: fmt.Sprintf("provider %d has %d fields, want %d — the five are "+
					"label, name, issuer, clientID and clientSecret, separated by %q "+
					"(the client secret may be empty, but write the trailing %q)",
					i+1, len(fields), providerFieldCount, providerFieldSeparator, providerFieldSeparator),
			}
		}

		p := OIDCProvider{
			Label:        strings.TrimSpace(fields[0]),
			Name:         strings.TrimSpace(fields[1]),
			Issuer:       strings.TrimSpace(fields[2]),
			ClientID:     strings.TrimSpace(fields[3]),
			ClientSecret: strings.TrimSpace(fields[4]),
		}

		if p.Label == "" {
			return nil, &Error{
				Key:    key,
				Reason: ReasonInvalid,
				Detail: fmt.Sprintf("provider %d has an empty label; it is the key half of "+
					"the users table's (oidc_issuer_label, oidc_subject) and one label per "+
					"trust root is the policy", i+1),
			}
		}
		if prev, dup := seen[p.Label]; dup {
			// This is the silent-collision case: two providers under one label
			// mean the second's subjects resolve to the first's users, and no
			// constraint downstream can tell them apart.
			return nil, &Error{
				Key:    key,
				Reason: ReasonInvalid,
				Detail: fmt.Sprintf("provider %d repeats the label %q used by provider %d; "+
					"labels scope subjects, so two trust roots must not share one",
					i+1, p.Label, prev+1),
			}
		}
		seen[p.Label] = i

		if err := validateProviderIssuer(p.Issuer, allowPlainHTTP); err != nil {
			return nil, &Error{Key: key, Reason: ReasonInvalid, Detail: err.Error()}
		}
		if p.ClientID == "" {
			return nil, &Error{
				Key:    key,
				Reason: ReasonInvalid,
				Detail: fmt.Sprintf("provider %d has an empty client id", i+1),
			}
		}

		providers = append(providers, p)
	}

	if len(providers) == 0 {
		return nil, &Error{
			Key:    key,
			Reason: ReasonInvalid,
			Detail: "must list at least one provider as label|name|issuer|clientID|clientSecret",
		}
	}
	return providers, nil
}

// validateProviderIssuer requires an absolute http(s) URL with a host, and
// requires https unless the caller allows plain HTTP for a local IdP.
func validateProviderIssuer(issuer string, allowPlainHTTP bool) error {
	u, err := url.Parse(issuer)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return fmt.Errorf("must contain an absolute issuer URL such as https://sso.example.com")
	}
	switch strings.ToLower(u.Scheme) {
	case "https":
		return nil
	case "http":
		if allowPlainHTTP {
			return nil
		}
		return fmt.Errorf("issuer must use https; http is only accepted when LEVER_ENV=dev, " +
			"for a local Identity Provider")
	default:
		return fmt.Errorf("issuer must use the https scheme (http only in dev)")
	}
}

// parseTrustedProxies parses a comma-separated list of CIDR prefixes.
//
// Every element is validated with netip.ParsePrefix and rejected on failure
// rather than skipped. A prefix that silently never matches is worse than a
// startup error, because the client address an abuse control is keyed on would
// fall back to the raw TCP peer for exactly the hops the operator meant to
// trust — and that fallback is the direction an attacker wants.
func parseTrustedProxies(key, value string) ([]netip.Prefix, error) {
	fields := strings.Split(value, ",")
	prefixes := make([]netip.Prefix, 0, len(fields))

	for i, field := range fields {
		cidr := strings.TrimSpace(field)
		if cidr == "" {
			// Same reasoning as the provider list's trailing separator: an
			// empty element between two commas is a typo, and a trailing comma
			// is a list terminator.
			if i == 0 || i == len(fields)-1 {
				continue
			}
			return nil, &Error{
				Key:    key,
				Reason: ReasonInvalid,
				Detail: fmt.Sprintf("element %d is empty; expected comma-separated CIDR prefixes", i+1),
			}
		}
		prefix, err := netip.ParsePrefix(cidr)
		if err != nil {
			return nil, &Error{
				Key:    key,
				Value:  cidr,
				Reason: ReasonInvalid,
				Detail: fmt.Sprintf("element %d is not a CIDR prefix such as 10.0.0.0/8", i+1),
				Err:    err,
			}
		}
		prefixes = append(prefixes, prefix)
	}

	if len(prefixes) == 0 {
		return nil, &Error{
			Key:    key,
			Reason: ReasonInvalid,
			Detail: "must list at least one CIDR prefix such as 10.0.0.0/8",
		}
	}
	return prefixes, nil
}

// renderOIDCProviders renders the provider list for Safe() with every client
// secret masked, one provider per line, in the [set]/[unset] shape
// LEVER_SMTP_PASSWORD already uses.
//
// This function is the reason a secret cannot reach the startup log: logStartup
// prints Safe() at Info on every boot, so a field this omits is a field written
// to the journal in plaintext. TestSafeMasksEveryOIDCClientSecret is the
// assertion that keeps it honest.
//
// The rest of each provider IS rendered. Masking the whole variable would pass a
// leak sweep and hide the one line an incident thread needs — which providers are
// configured and which discovery URLs they point at.
func renderOIDCProviders(providers []OIDCProvider) string {
	if len(providers) == 0 {
		return unset
	}

	lines := make([]string, 0, len(providers))
	for _, p := range providers {
		secret := unset
		if p.ClientSecret != "" {
			secret = redacted
		}
		lines = append(lines, fmt.Sprintf("%s name=%s issuer=%s client_id=%s client_secret=%s",
			p.Label, orUnset(p.Name), p.Issuer, p.ClientID, secret))
	}
	return strings.Join(lines, "\n")
}

// renderTrustedProxies renders the allowlist for Safe(). It is not a secret, so
// it renders its value; an empty allowlist means "trust nothing", which reads as
// [unset] rather than as an empty string.
func renderTrustedProxies(prefixes []netip.Prefix) string {
	if len(prefixes) == 0 {
		return unset
	}
	cidrs := make([]string, 0, len(prefixes))
	for _, p := range prefixes {
		cidrs = append(cidrs, p.String())
	}
	return strings.Join(cidrs, ", ")
}
