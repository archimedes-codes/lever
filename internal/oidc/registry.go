// The registry: one client per configured provider, keyed by the operator's label.
//
// The label is the key and the raw `iss` is not, which is ADR 0003's central
// decision. Discovery URLs and `iss` claims diverge constantly — across proxy
// re-hosting, trailing-slash drift and Google's scheme variance — so a key built
// from either would be a key built on a value that moves. Zero surveyed systems
// store a bare globally-unique `sub`: Keycloak keys on (IDENTITY_PROVIDER,
// USER_ID), GitLab on (extern_uid, provider), Grafana on (auth_module, auth_id),
// and Ory Kratos now requires the discriminator.
//
// The registry takes []ProviderConfig rather than a *config.Config so this package
// imports nothing of ours. cmd/lever's buildOIDC does the mapping, and that is the
// only place internal/config meets internal/oidc.

package oidc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
)

// Registry holds one client per configured provider, keyed by label.
//
// It is built once at startup and read from every request goroutine afterwards —
// the login page lists it while a callback verifies against it — so every field is
// written before publication and read only afterwards. No mutex is needed for
// that, and adding one would suggest the registry mutates.
type Registry struct {
	// flows is keyed by the operator-chosen label.
	flows map[string]*flow
	// order is the configuration order, so the login page does not reshuffle
	// between boots.
	order []string
	// names is the display name per label, for the login page. It is a second
	// slice rather than a field on flow because a display name is presentation
	// and a flow is a client.
	names []ProviderConfig
	// logger records what was built. It never receives a client secret.
	logger *slog.Logger
}

// New builds one client per provider at startup, keyed by Label, over the spec
// discovery path and DefaultRedirectURI.
//
// ctx bounds the boot-time discovery fetch: it is the caller's cancellation
// scope over the outbound HTTPS the constructor performs, so a caller that
// shuts the process down mid-boot stops the fetch instead of letting it run to
// completion against a dead process. New is a thin wrapper over
// NewWithDiscovery and passes the context straight through.
//
// This is the entry point production uses. NewWithDiscovery is the seam a test
// uses, and nothing else should call it.
//
// Discovery and the JWKS fetch both happen HERE, so a hit on /auth/login cannot
// trigger an outbound fetch and a provider whose keys cannot be fetched fails at
// startup rather than at the first login.
//
// A duplicate label is a CONFIGURATION ERROR at load time rather than a runtime
// surprise: two providers under one label would resolve the second's subjects to
// the first's users, and no constraint downstream can tell them apart.
// internal/config rejects the same thing first; this re-checks it so the package is
// safe on its own rather than safe only when wired through the composition root.
//
// An empty provider list is NOT an error here — it yields a registry whose every
// lookup fails with ErrNotConfigured — because a process must still boot with no
// providers configured, exactly as it must boot with no database.
func New(ctx context.Context, providers []ProviderConfig, logger *slog.Logger) (*Registry, error) {
	return NewWithDiscovery(ctx, providers, logger, nil, DefaultRedirectURI)
}

// NewWithRedirectURI builds a registry using the production discovery path and
// the supplied absolute callback URI. It is used by the composition root, which
// owns LEVER_BASE_URL; internal/oidc deliberately does not import config.
func NewWithRedirectURI(ctx context.Context, providers []ProviderConfig, logger *slog.Logger, redirectURI string) (*Registry, error) {
	return NewWithDiscovery(ctx, providers, logger, nil, redirectURI)
}

// NewWithDiscovery builds the registry with an explicit discovery function, HTTP
// client and redirect URI.
//
// ctx bounds the discovery fetch this constructor performs for every provider:
// the fetch belongs to the CALLER's lifecycle, not to a context this package
// manufactures, so cancelling ctx cancels the fetch and NewWithDiscovery fails
// rather than blocking boot on a provider that will never be reachable.
//
// It exists for two callers and for no other reason. The first is a test, which
// needs the registry to talk to a fixture rather than to a real provider; the
// second would be a deployment whose discovery document lives somewhere other than
// the spec path, and no such deployment is planned. Production code calls New.
//
// A nil discovery falls back to the spec-path fetch, a nil client to
// http.DefaultClient, and an empty redirect URI to DefaultRedirectURI, so the
// zero-value case is the safe one rather than a broken one.
func NewWithDiscovery(ctx context.Context, providers []ProviderConfig, logger *slog.Logger, discovery discoveryFunc, redirectURI string) (*Registry, error) {
	if logger == nil {
		logger = slog.Default()
	}

	registry := &Registry{
		flows:  make(map[string]*flow, len(providers)),
		order:  make([]string, 0, len(providers)),
		names:  slices.Clone(providers),
		logger: logger,
	}
	if len(providers) == 0 {
		// The un-configured case is the safe one and it is not an error: the
		// login route answers ErrNotConfigured rather than falling back to a
		// provider nobody chose.
		logger.Info("no OIDC providers configured; the login route will report it")
		return registry, nil
	}

	seen := make(map[string]int, len(providers))

	// The redirect URI is ONE CONSTANT for the whole registry: lever is
	// simultaneously the relying party and the origin of the redirect target, so
	// there is exactly one valid value and it is not per provider. That is what
	// makes the exact-match check meaningful rather than a table to get wrong.
	if redirectURI == "" {
		redirectURI = DefaultRedirectURI
	}

	for i, provider := range providers {
		if err := validateProvider(provider, i); err != nil {
			return nil, err
		}
		if previous, duplicate := seen[provider.Label]; duplicate {
			// The label is configuration rather than a secret, so naming it is
			// right; a client secret would not be.
			return nil, fmt.Errorf("oidc: provider %d repeats the label %q used by provider %d: %w",
				i+1, provider.Label, previous+1, errDuplicateLabel)
		}
		seen[provider.Label] = i

		built, err := newFlow(ctx, flowInput{
			label:        provider.Label,
			issuer:       provider.Issuer,
			clientID:     provider.ClientID,
			clientSecret: provider.ClientSecret,
			redirectURI:  redirectURI,
			discovery:    discovery,
		})
		if err != nil {
			return nil, err
		}

		registry.flows[provider.Label] = built
		registry.order = append(registry.order, provider.Label)

		// The label, the display name and the issuer are configuration, not
		// credentials, so all three are logged. The client secret is not, and it
		// is not a field of anything this function renders.
		logger.Info("configured OIDC provider",
			"label", provider.Label, "name", provider.Name, "issuer", provider.Issuer)
	}

	return registry, nil
}

// Verifier returns the verifier for one label, or an error wrapping
// ErrNotConfigured.
//
// An unknown label and an un-configured deployment are the same fact from the
// caller's side — there is no provider by that name — so they carry the same
// sentinel and no caller compares an error by string.
func (r *Registry) Verifier(label string) (Verifier, error) {
	built, ok := r.flows[label]
	if !ok {
		return nil, fmt.Errorf("oidc: verifier for %q: %w", label, ErrNotConfigured)
	}
	return built, nil
}

// Labels returns the configured labels in configuration order, for the login page.
func (r *Registry) Labels() []string {
	return slices.Clone(r.order)
}

// Provider returns the display name configured for a label, and whether the label
// is configured at all. The login page renders this rather than the label, because
// a label is a namespace and a name is what a human reads.
func (r *Registry) Provider(label string) (name string, ok bool) {
	for _, candidate := range r.order {
		if candidate == label {
			return r.displayName(label), true
		}
	}
	return "", false
}

// displayName looks a provider's display name up, falling back to the label when
// the operator configured none.
//
// The fallback is the difference between a login page that renders one button per
// provider and one that renders a blank one. An empty Name is legal configuration —
// internal/config does not require it — so the label is what stands in.
func (r *Registry) displayName(label string) string {
	for _, provider := range r.names {
		if provider.Label == label {
			if provider.Name == "" {
				return label
			}
			return provider.Name
		}
	}
	return label
}

// errDuplicateLabel means two providers were configured under one label.
var errDuplicateLabel = errors.New("oidc: labels scope subjects, so two trust roots must not share one")

// validateProvider checks one provider's configuration before discovery runs.
func validateProvider(provider ProviderConfig, index int) error {
	if strings.TrimSpace(provider.Label) == "" {
		return fmt.Errorf("oidc: provider %d has an empty label: %w", index+1, errMissingLabel)
	}
	if provider.Issuer == "" || provider.ClientID == "" {
		// Discovery cannot run without both, and failing at startup is cheaper
		// than failing at the first login.
		return fmt.Errorf("oidc: provider %d (%s) is missing an issuer or a client id: %w",
			index+1, provider.Label, ErrNotConfigured)
	}
	return nil
}
