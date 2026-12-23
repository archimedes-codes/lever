// The website settings seam: settingsViewFor in web.go and settingsAdapter in
// web_settings.go, kept together because they are the same collaborator seen from
// the two sides of the composition root.

package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/archimedes-codes/lever/internal/config"
	"github.com/archimedes-codes/lever/internal/settings"
	"github.com/archimedes-codes/lever/internal/store"
	"github.com/archimedes-codes/lever/internal/web"
)

// TestSettingsViewForIsNilExactlyWhenTheSettingsCollaboratorIs: the pin's
// counterpart. WebsiteConfig.Settings is an INTERFACE, and an interface field
// holding a nil settingsAdapter would PASS the handler's `cfg.Settings == nil`
// check and panic on the first call instead of answering 503 — the typed-nil
// hazard server.NewSettingsService's doc names one layer up. settingsViewFor is
// the only way to get that field, and this is where its nil branch is proven.
//
// Both halves are checked, because the property is "either half missing means no
// collaborator" rather than "a nil service means no collaborator": the store half
// is the no-database case and the service half is the no-master-key case, and the
// website answers 503 for both without telling them apart.
func TestSettingsViewForIsNilExactlyWhenTheSettingsCollaboratorIs(t *testing.T) {
	cfg := &config.Config{Env: config.EnvDev, SettingsMasterKey: strings.Repeat("k", 32)}

	// Both halves missing: no database and no key.
	if view := settingsViewFor(nil, nil, cfg); view != nil {
		t.Errorf("settingsViewFor(nil, nil) = %v, want nil: both halves missing means "+
			"the website answers 503, and a typed nil would panic instead", view)
	}
	// A store with no settings service is the no-database half of the pair.
	if view := settingsViewFor(&store.PG{}, nil, cfg); view != nil {
		t.Errorf("settingsViewFor(pg, nil) = %v, want nil: no settings collaborator "+
			"means the view answers 503", view)
	}
	// And the inverse: both halves present means a real seam. buildSettingsService
	// is called rather than hand-built, because its nil rule IS the property under
	// test and a hand-built service would prove nothing about it.
	svc := buildSettingsService(&store.PG{}, cfg)
	if svc == nil {
		t.Fatal("buildSettingsService returned nil for a *store.PG and a 32-byte key")
	}
	if view := settingsViewFor(&store.PG{}, svc, cfg); view == nil {
		t.Error("settingsViewFor returned nil with both halves present: the settings " +
			"view would answer 503 on a deployment that HAS a settings collaborator")
	}
}

// TestSettingsAdapterAnswersTheDisabledStoreWithAWrappedError: the adapter reads
// the row and reports METADATA, and against a store with no pool every settings
// statement answers store.ErrDisabled. What is proven here is the shape of that
// failure path — a wrapped error and the ZERO status, never a half-filled one —
// which is the half of the contract a unit test can reach; reading a real row is
// integration-tagged territory in internal/store.
func TestSettingsAdapterAnswersTheDisabledStoreWithAWrappedError(t *testing.T) {
	adapter := settingsAdapter{
		pg:     &store.PG{},
		cipher: settings.New(nil),
	}

	status, err := adapter.SettingsStatusFor(context.Background(), "user-1")
	if err == nil {
		t.Fatal("SettingsStatusFor against a disabled store returned no error")
	}
	if !errors.Is(err, store.ErrDisabled) {
		t.Errorf("SettingsStatusFor error = %v, want it to wrap store.ErrDisabled", err)
	}
	if status != (web.SettingsStatus{}) {
		t.Errorf("SettingsStatusFor returned %+v after a failed read, want the zero "+
			"status: a half-filled status would render a version that was never read", status)
	}

	// The reset forwards the store's answer untouched, which for a pool-less store
	// is the same wrapped sentinel rather than a nil.
	if err := adapter.ResetSettings(context.Background(), "user-1"); err == nil {
		t.Error("ResetSettings against a disabled store returned no error")
	}
}
