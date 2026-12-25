package main

import (
	"context"
	"fmt"
	"log/slog"
	"net/url"
	"strings"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/oidc"
)

// oidcCallbackURL derives Lever's absolute OAuth callback from its public base
// URL. An empty base URL uses the same localhost default as config.Load for
// hand-built configurations; request Host headers are never consulted.
func oidcCallbackURL(baseURL string) (string, error) {
	if baseURL == "" {
		baseURL = "http://localhost:8080"
	}
	u, err := url.Parse(baseURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", fmt.Errorf("LEVER_BASE_URL must be an absolute URL")
	}
	u.Path = strings.TrimSuffix(u.Path, "/") + oidc.DefaultRedirectURI
	u.RawPath = ""
	u.RawQuery = ""
	u.Fragment = ""
	return u.String(), nil
}

// buildOIDC builds the provider registry, or nil when no provider is configured.
// Discovery and JWKS fetching happen at boot, so an unreachable provider fails
// startup rather than the first login.
func buildOIDC(ctx context.Context, cfg *config.Config, logger *slog.Logger) (*oidc.Registry, error) {
	if len(cfg.OIDCProviders) == 0 {
		logger.Info("OIDC: no providers configured, /auth/login will answer 503")
		return nil, nil
	}

	providers := make([]oidc.ProviderConfig, 0, len(cfg.OIDCProviders))
	for _, provider := range cfg.OIDCProviders {
		providers = append(providers, oidc.ProviderConfig{
			Label:        provider.Label,
			Name:         provider.Name,
			Issuer:       provider.Issuer,
			ClientID:     provider.ClientID,
			ClientSecret: provider.ClientSecret,
		})
	}

	redirectURI, err := oidcCallbackURL(cfg.BaseURL)
	if err != nil {
		return nil, fmt.Errorf("lever: build OIDC callback: %w", err)
	}
	registry, err := oidc.NewWithRedirectURI(ctx, providers, logger, redirectURI)
	if err != nil {
		// The error names a label or an issuer, never a client secret.
		return nil, fmt.Errorf("lever: build OIDC registry: %w", err)
	}
	return registry, nil
}
